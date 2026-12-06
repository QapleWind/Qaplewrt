#!/bin/sh
# 仅接受非空 IPv4 CIDR 网段清单。
case "$1" in
 cidr) awk '
 /^[ \t]*(#|$)/ {next}
 {if(NF!=1) exit 1; n=split($1,a,"/"); if(n!=2 || a[2]!~/^[0-9]+$/ || a[2]>32) exit 1;
 n=split(a[1],b,"."); if(n!=4) exit 1;
 for(i=1;i<=4;i++) if(b[i]!~/^[0-9]+$/ || b[i]>255) exit 1; count++}
 END {if(!count) exit 1}' "$2" ;;
 *) exit 1 ;;
esac
