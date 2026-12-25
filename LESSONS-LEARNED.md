# Lessons learned

Mistakes made while building this table, and how each was found and fixed. Check this before changing the table.

## Check that a value is actually used before building a cheat on it
`Director.ClockSpeedModifier` looked like the obvious way to slow time, but nothing in the game ever calls its getter, so changing it does nothing. Before writing a cheat, list who reads the field or calls its getter (`xref`). Time control hooks the clock write in `Director.Update` instead.

## Name things from the code, not from a guess
`Wallet.TryToPayTaxes` and `DebugDisableTaxes` were first labelled as "dropping coins when the bag is full". In-game values (a "limit" of 1) showed that was wrong: "taxes" are your **villagers giving you their coins**. The real overflow is `CurrencyBag.CurrencyFell` calling `Player.CoinFellFromBag`. The wrong switch and label were removed.

## Clear a request before acting on it, and lock against re-entry
The first spawner reset its "spawn this" value to Idle only **after** spawning. Spawning a hermit makes the game run the hooked player update again mid-spawn, so the hook saw the request still set and spawned a crowd of bakers. Fix: copy the request, clear it, then spawn, and hold a busy flag (`shSpawnBusy`) so the hook never runs inside itself. The emulator test now checks the request is cleared and the lock is held before any spawn call.

## Never touch a register before saving it
When Give coins/gems was added, the "anything requested?" check used `eax` before `rax` was pushed, which would have corrupted the game's register. The emulator test caught it ("RAX not restored"). Fix: compare the request values in memory (`cmp dword ptr [...],0`) so no register is touched before the save.

## Test with the real calling convention
Windows x64 passes structs bigger than 8 bytes, like `Vector3` and `Quaternion`, as pointers to a copy, and a function returning a `Vector3` takes a hidden buffer pointer in `rcx`. The stack pointer must be a multiple of 16 at every `call`. The spawner test checks all of these with stand-in functions.

## Generic classes don't show real offsets
Fields of generic classes such as `CurrencyMap<T>` all show `// 0x0` in the dump. Don't guess their offsets; find a non-generic function that uses them, or skip the value.

## Check test harness bugs separately from table bugs
Two test failures were in the test code, not the table (a doubled `dword ptr` and a wrong list index). Read the failure before changing the table.

## Writing to static fields needs the class info slot
Static fields are found through the class info pointer: `[[GameAssembly.dll + ClassInfo] + B8] + offset`. The `+B8` step comes from the helper at `GameAssembly.dll+5AD0`, which every static access in this build goes through.
