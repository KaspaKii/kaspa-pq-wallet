// Touch ID check for the device session (wallet/biometric.py).
// Copyright (c) 2026 KiiLabs.
//
// Exit 0 only when the enrolled owner touched the sensor. The policy is
// biometrics only: no device-password fallback, so a password dialog can
// never be counted as Touch ID.
//
//   swift touchid.swift [reason]   prompt, exit 0 on a match
//   swift touchid.swift --probe    no prompt: exit 0 if Touch ID can be used
//
// Exit 1: refused, cancelled or timed out. Exit 2: Touch ID is unavailable.
import Foundation
import LocalAuthentication

let args = CommandLine.arguments.dropFirst()
let probe = args.first == "--probe"
let reason = probe ? "" : (args.first ?? "unlock the PQ wallet device session")

let context = LAContext()
var availability: NSError?
guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &availability) else {
    FileHandle.standardError.write(
        "Touch ID unavailable: \(availability?.localizedDescription ?? "unknown")\n".data(using: .utf8)!)
    exit(2)
}
if probe {
    exit(0)
}

final class Outcome: @unchecked Sendable {
    var matched = false
    var detail = ""
}
let outcome = Outcome()
let done = DispatchSemaphore(value: 0)
context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, error in
    outcome.matched = success
    outcome.detail = error?.localizedDescription ?? ""
    done.signal()
}
done.wait()
if !outcome.matched {
    FileHandle.standardError.write("Touch ID refused: \(outcome.detail)\n".data(using: .utf8)!)
    exit(1)
}
exit(0)
