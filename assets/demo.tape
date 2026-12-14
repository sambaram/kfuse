# Record a ~20-second kfuse demo with Charmbracelet VHS:
#   vhs demo.tape
# or:
#   ./scripts/record-demo.sh
#
# The hidden setup builds kfuse and a deterministic mock agent, then points a
# temporary HOME at a local fake upstream. The visible session shows:
#   1. a credential leak and a $1 budget hard stop
#   2. a streamed rm -rf tool call replaced with end_turn
#   3. the compact `kfuse receipt --share` launch card
# Commit assets/demo.gif after recording.

Output assets/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1100
Set Height 760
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

Type "kfuse run --budget 1.00 -- kfuse-demo-agent budget"
Enter
Sleep 4500ms

Type "clear"
Enter
Type "kfuse run --budget 1.00 -- kfuse-demo-agent guard"
Enter
Sleep 2500ms

Type "clear"
Enter
Type "kfuse receipt --share"
Enter
Sleep 2500ms
