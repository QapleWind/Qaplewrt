// macOS ARM64 test harness. No network or shared directory.
// Optional private temporary image is used only for persistence tests.
import Foundation
import Virtualization

guard (3...4).contains(CommandLine.arguments.count) else {
    fputs("usage: isolated-vm KERNEL INITRAMFS [PRIVATE_TEMP_IMAGE.ext4]\n", stderr)
    exit(2)
}
let config = VZVirtualMachineConfiguration()
let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: CommandLine.arguments[1]))
boot.initialRamdiskURL = URL(fileURLWithPath: CommandLine.arguments[2])
boot.commandLine = "console=hvc0 rdinit=/init panic=0 quiet hpc.isolated_vm=1"
config.bootLoader = boot
config.cpuCount = 2
config.memorySize = 1024 * 1024 * 1024
config.networkDevices = []
config.storageDevices = []
if CommandLine.arguments.count == 4 {
    let path = CommandLine.arguments[3]
    let url = URL(fileURLWithPath: path).standardizedFileURL
    guard (url.path.hasPrefix("/private/tmp/hpc-kernel-vm/") || url.path.hasPrefix("/tmp/hpc-kernel-vm/")), url.path.hasSuffix(".ext4"),
          url.resolvingSymlinksInPath().path == url.path,
          let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
          attrs[.type] as? FileAttributeType == .typeRegular else {
        fputs("private temporary regular image required\n", stderr); exit(2)
    }
    do {
        boot.commandLine += " hpc.private_disk=1"
        let attachment = try VZDiskImageStorageDeviceAttachment(url: url, readOnly: false)
        config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: attachment)]
    } catch { fputs("private test image: \(error)\n", stderr); exit(1) }
}
let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
serial.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: FileHandle.standardInput, fileHandleForWriting: FileHandle.standardOutput)
config.serialPorts = [serial]
do { try config.validate() } catch {
    fputs("VM configuration: \(error)\n", stderr); exit(1)
}
class Delegate: NSObject, VZVirtualMachineDelegate {
    func guestDidStop(_ virtualMachine: VZVirtualMachine) { exit(0) }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        fputs("VM stopped: \(error)\n", stderr); exit(1)
    }
}
let delegate = Delegate()
let vm = VZVirtualMachine(configuration: config)
vm.delegate = delegate
vm.start { result in
    if case .failure(let error) = result {
        fputs("VM start: \(error)\n", stderr); exit(1)
    }
}
// A guest panic must not leave an unattended VM running indefinitely.
DispatchQueue.main.asyncAfter(deadline: .now() + 180) { exit(124) }
RunLoop.main.run()
