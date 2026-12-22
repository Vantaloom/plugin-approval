# Approval

The gate in front of the commands of agents. One package, two plugins that can be switched off one by one.

| Directory | |
| --- | --- |
| `gate/` | `builtin.auto-approval`: the mechanical classifier, the ladder of decisions, the approval model, appeals, and one record per decision. |
| `jev/` | `builtin.jev`: scores a command through a JEV channel of the model gateway, and previews what a deletion would remove. |
| `main.go` | Puts the two into one program, each still runs in a process of its own. |
| `plugins/<plugin id>/` | Manifest and interface of each plugin. |

- Local development expects the main repository checked out at `../../Vantaloom-ui`: the Go SDK, the generated protocol code and the interface SDK come from there.
- Built and released across 6 platforms (`linux/darwin/windows × amd64/arm64`) by the shared release workflow (`release-plugin.yml` on the `plugin-sdk` branch of `Vantaloom/Vantaloom-plugins`).
