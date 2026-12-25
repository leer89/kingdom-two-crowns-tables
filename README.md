# Kingdom Two Crowns cheat tables

A Cheat Engine table for **Kingdom Two Crowns** (PC, Steam), plus the Python script that builds and checks it.

Most of the cheats use switches the developers left in the game's code, such as `Wallet.InfiniteMoney`, `Wall.InvunerableWalls` and `Player.DebugInfiniteStamina`. The rest are small code patches and hooks.

> **Back up your save folder before using this.** Some cheats change your save for good, such as auto-build, tech unlocks and anything you spawn.
> **For solo play.** Spawned objects and some cheats aren't synced to a co-op partner.

## Game version

Built for the Unity 6 (IL2CPP) build whose `GameAssembly.dll` is **225,393,152 bytes** (December 2026).

After a game update:
- The **code scripts refuse to turn on** instead of patching the wrong place. Each one checks the original bytes first with `assert`.
- The **developer switches have no such check.** Don't use them until the table has been rebuilt for the new version.

## How to use

1. Start the game and load a save.
2. Open Cheat Engine, click the computer icon and pick `KingdomTwoCrowns.exe`.
3. Open `KingdomTwoCrowns.CT`. If Cheat Engine asks whether to keep the current list, choose **No**.
4. Tick one cheat at a time.
5. For entries with values under them (Time control, Mount speed, Player 1 hook), tick the parent entry first. The values show `??` until it's on, and for the hooks until the game runs that code (move your monarch for a moment).

## What's in the table

| Cheat | How it works | Status |
|---|---|---|
| Infinite coins and gems | Developer switch `Wallet.InfiniteMoney`. You keep what you pay. You need at least 1 of a currency before you can pay with it | Coins confirmed working |
| Invulnerable walls | Developer switch `Wall.InvunerableWalls` | Untested |
| Infinite mount stamina | Developer switch `Player.DebugInfiniteStamina` | Untested |
| Auto-build | Developer switch `ConstructionBuildingComponent.AllAutoBuild`. Anything you pay for builds itself | Untested |
| Auto-chop marked trees | Developer switch `WorkableTree.AutoChopTrees` | Untested |
| No greed from portals or waves | Developer switch `Portal.DebugDisableSpawns` | Untested |
| No upgrade cooldown | Developer switch `PayableUpgrade.DebugDisableCooldown`. Turn it on **before** loading your save | Untested |
| Full bag never spills coins or gems | Patches `Player.CoinFellFromBag` to return straight away | Untested |
| Unlock stone / iron buildings | Makes `Kingdom.get_StoneBuildingUnlocked` / `get_IronBuildingUnlocked` always return true | Untested |
| Time control | Hook in `Director.Update`. **Time speed**: 1 normal, 0.5 slower, 0 frozen, 2 faster. Also shows and sets the current hour | Untested |
| Mount speed | Hooks the walk and gallop speeds in `Player.SetActionState`. Takes effect at your next walk/gallop switch | **Known issue:** reported not turning on, being investigated |
| Give coins / Give gems | Player 1 hook calls the game's `Wallet.AddCurrency` | Untested |
| Spawner | Player 1 hook calls `Resources.Load` and `Object.Instantiate` next to your monarch: all 7 hermits, merchant, vagrant, baker buildings | Spawning confirmed working. A bug that spawned many copies is fixed; the fix is untested in game |

### Spawner notes

- Pick from the **SPAWN** list (double-click its value). If you get a text box, type the number: 1 Baker, 2 Knight, 3 Ballista, 4 Horn, 5 Horsekeeper, 6 Fire, 7 Demolisher, 8 Merchant, 9 Vagrant, 10 Baker tower, 11 Baker hermit house.
- It resets to Idle once spawned. **Last spawn result** says whether it worked.
- Spawned objects may not save, and the game deletes hermits it decides are outside their home island.
- The **Baker hermit** is what makes vagrants come to your town: when you buy bread, the baker calls nearby vagrants to come and eat.

## Rebuilding the table

`build_k2c.py` writes the table and checks it against your copy of the game. You need Python 3 and:

```
pip install pefile keystone-engine unicorn
python build_k2c.py "C:\Program Files (x86)\Steam\steamapps\common\Kingdom Two Crowns\GameAssembly.dll"
```

It:
1. Checks the original bytes at every patched address match your `GameAssembly.dll`, and stops if any don't.
2. Runs each hook in the [Unicorn](https://www.unicorn-engine.org/) CPU emulator with stand-in game functions. That checks the maths, the arguments passed to game functions, that the stack stays aligned and that every register is restored.
3. Writes `KingdomTwoCrowns.CT` next to the script.

The addresses came from a class dump made with the Unity 6 (metadata v39) fork of Il2CppDumper, [roytu/Il2CppDumper](https://github.com/roytu/Il2CppDumper) (branch `v39`). The dump itself isn't in this repo, because it's generated from the game's files.

## Ideas not done yet

- **World seed:** `Level.seed` exists, but nothing links a seed to which hermits or merchants appear, so it would take trial and error.
- **Raw coin and gem counts:** the wallet stores them through a runtime lookup I couldn't pin to a fixed offset.
- **Player 2:** the player hook only captures player 1.
