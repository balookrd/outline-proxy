import Foundation

let controller = ProcessController.shared

controller.stopTun {
    try controller.runCheckedCommand("/bin/sh", ["-c", "echo mock-stop-failed >&2; exit 1"])
}
guard case .error(let message) = controller.currentState, message.contains("mock-stop-failed") else {
    fatalError("A failed stop must report the helper error instead of reporting a disconnected tunnel")
}

controller.stopTun {
    try controller.runCheckedCommand("/usr/bin/true", [])
}
guard controller.currentState == .stopped else {
    fatalError("A successful stop must set the controller state to stopped")
}

print("PASS: TUN stop result tests")
