// Package management provides only local draft storage and offline policy
// operations. It must never import an execution/transport/service package.
package management

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"homelab-policy-controller/internal/policy"
)

//go:embed default.yaml
var defaultConfig []byte

type Document struct {
	Schema   string        `json:"schema"`
	Revision uint32        `json:"revision"`
	Config   policy.Config `json:"config"`
	Checksum string        `json:"checksum"`
}
type Store struct {
	mu   sync.Mutex
	dir  string
	doc  Document
	lock *os.File
}

func checksum(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}
func clone[T any](v T) T { b, _ := json.Marshal(v); var out T; _ = json.Unmarshal(b, &out); return out }
func Offline(c *policy.Config) error {
	if c == nil || c.Controller.Mode != "offline" || !c.Controller.ReadOnly || c.Controller.Publishing.Enabled || c.Controller.Publishing.AutoApply || c.Controller.DNSObservation.Enabled || c.Execution.Conntrack.GlobalFlushAllowed {
		return fmt.Errorf("offline/read_only required; publishing, observation and global flush must remain disabled")
	}
	for _, n := range c.Nodes {
		if n.EnabledForApply {
			return fmt.Errorf("device application must remain disabled")
		}
	}
	// Typed software objects contain references only; reject material before any
	// storage, validation result or preview can echo it back.
	if c.Management != nil {
		for _, n := range c.Management.SoftwareNodes {
			for _, ref := range n.SecretRefs {
				if !policy.IsSecretRef(ref) {
					return fmt.Errorf("credentials must use secret:// references; material is neither stored nor returned")
				}
			}
		}
	}
	return nil
}
func NewStore(dir string, resume bool, initial *policy.Config) (result *Store, err error) {
	abs, e := filepath.Abs(dir)
	if e != nil {
		return nil, e
	}
	parent, e := filepath.EvalSymlinks(filepath.Dir(abs))
	if e != nil {
		return nil, e
	}
	abs = filepath.Join(parent, filepath.Base(abs))
	s := &Store{dir: abs}
	defer func() {
		if result == nil {
			s.Close()
		}
	}()
	if resume {
		st, e := os.Lstat(abs)
		if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
			return nil, fmt.Errorf("resume requires a private directory mode 0700")
		}
		path := filepath.Join(abs, "draft.json")
		if e = s.acquire(); e != nil {
			return nil, e
		}
		st, e = os.Lstat(path)
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			return nil, fmt.Errorf("draft must be regular mode 0600")
		}
		b, e := policy.ReadLocal(path)
		if e != nil {
			return nil, e
		}
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if e = d.Decode(&s.doc); e != nil {
			return nil, fmt.Errorf("invalid draft store")
		}
		want := s.doc.Checksum
		if d.Decode(new(any)) != io.EOF {
			return nil, fmt.Errorf("trailing draft store data")
		}
		s.doc.Checksum = ""
		if checksum(s.doc) != want || s.doc.Schema != "hpc.local-draft/v1alpha1" || s.doc.Revision == 0 {
			return nil, fmt.Errorf("draft checksum/schema mismatch")
		}
		s.doc.Checksum = want
		if e = Offline(&s.doc.Config); e != nil {
			return nil, e
		}
		return s, nil
	}
	if initial == nil {
		var c policy.Config
		if e = policy.DecodeStrict(defaultConfig, &c); e != nil {
			return nil, e
		}
		initial = &c
	}
	if e = Offline(initial); e != nil {
		return nil, e
	}
	if e = os.Mkdir(abs, 0700); e != nil {
		return nil, fmt.Errorf("state directory must be new (or explicitly resume): %w", e)
	}
	s.doc = Document{Schema: "hpc.local-draft/v1alpha1", Revision: 1, Config: clone(*initial)}
	if e = s.acquire(); e != nil {
		return nil, e
	}
	if e = s.persist(); e != nil {
		return nil, e
	}
	return s, nil
}
func (s *Store) acquire() error {
	f, e := os.OpenFile(filepath.Join(s.dir, ".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return fmt.Errorf("private store lock unavailable")
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		f.Close()
		return fmt.Errorf("private store lock required")
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return fmt.Errorf("draft store already open by another process")
	}
	s.lock = f
	return nil
}
func (s *Store) Close() error {
	if s.lock == nil {
		return nil
	}
	f := s.lock
	s.lock = nil
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return f.Close()
}
func (s *Store) Get() Document { s.mu.Lock(); defer s.mu.Unlock(); return clone(s.doc) }
func (s *Store) Save(c policy.Config, expected uint32) (Document, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := Offline(&c); e != nil {
		return clone(s.doc), e
	}
	if expected != s.doc.Revision {
		return clone(s.doc), fmt.Errorf("draft revision changed; reload before saving")
	}
	if s.doc.Revision >= 1000000 {
		return clone(s.doc), fmt.Errorf("draft revision capacity exceeded")
	}
	prior := s.doc
	s.doc.Config = clone(c)
	s.doc.Revision++
	if e := s.persist(); e != nil {
		s.doc = prior
		return clone(prior), e
	}
	return clone(s.doc), nil
}
func (s *Store) persist() error {
	s.doc.Checksum = ""
	s.doc.Checksum = checksum(s.doc)
	b, e := json.MarshalIndent(s.doc, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(s.dir, ".draft-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(append(b, '\n'))
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), filepath.Join(s.dir, "draft.json")); e != nil {
		return e
	}
	d, e := os.Open(s.dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
