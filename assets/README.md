# Demo assets

`demo.gif` at the top of the README is generated from [`../demo.tape`](../demo.tape)
by Charmbracelet VHS:

```sh
./scripts/record-demo.sh
```

The recorder uses a local mock upstream and synthetic credentials only; it
never calls a real provider API. Commit the generated `demo.gif`.
