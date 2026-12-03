# Record a ~15-second kfuse demo with Charmbracelet VHS:
#   vhs demo.tape
# or:
#   ./scripts/record-demo.sh
#
# The hidden setup builds kfuse and a deterministic mock agent, then points a
# temporary HOME at a local fake upstream. The visible session shows:
#   1. kfuse run --budget 1.00 -- kfuse-demo-agent
#   2. an AWS key and an Anthropic key redacted before leaving 127.0.0.1
#   3. the HTTP 429 hard stop and the stderr session summary
#   4. the sanitized session log
# Commit assets/demo.gif after recording.

Output assets/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1100
Set Height 700
Set Padding 20
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms

Hide
Type "sh scripts/demo-setup.sh"
Enter
Sleep 800ms
Type `export HOME="$PWD/.demo-home"`
Enter
Type `export PATH="$PWD/bin:$PATH"`
Enter
Type "clear"
Enter
Show

Type "kfuse version"
Enter
Sleep 600ms

Type "kfuse run --budget 1.00 -- kfuse-demo-agent"
Enter
Sleep 4500ms

Type `cat "$HOME/.kfuse/latest.log"`
Enter
Sleep 2500ms
