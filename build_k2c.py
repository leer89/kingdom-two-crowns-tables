"""Builds KingdomTwoCrowns.CT and checks every patch against the real GameAssembly.dll.

Three kinds of cheat:
  1. Developer switches: static bools the devs left in the game. We just write 1 or 0.
     Path: [GameAssembly.dll + ClassInfo] -> +B8 (static data) -> +offset
  2. Code patches: replace a few bytes of an instruction.
  3. Hooks: jump to our own code, then back. Also used to capture object addresses.
"""
import re
import xml.etree.ElementTree as ET
import pefile
from keystone import Ks, KS_ARCH_X86, KS_MODE_64
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
import unicorn.x86_const as X

import sys, os
DLL = sys.argv[1] if len(sys.argv) > 1 else r"C:\Program Files (x86)\Steam\steamapps\common\Kingdom Two Crowns\GameAssembly.dll"
img = bytes(pefile.PE(DLL, fast_load=True).get_memory_mapped_image())
GA = "GameAssembly.dll"

# ---- 1. developer switches: (name, class info RVA, static offset, note) -----
SWITCHES = [
    ("Infinite coins and gems (you keep what you pay)", 0xCAF5B40, 0x0, "Wallet.InfiniteMoney"),
    ("Invulnerable walls", 0xCAF5A50, 0x0, "Wall.InvunerableWalls"),
    ("Infinite mount stamina", 0xCA879E0, 0x0, "Player.DebugInfiniteStamina"),
    ("Auto-build (anything you pay for builds itself)", 0xCAF47E0, 0x0, "ConstructionBuildingComponent.AllAutoBuild"),
    ("Auto-chop marked trees", 0xCAF9380, 0x1C, "WorkableTree.AutoChopTrees"),
    ("No greed from portals or waves", 0xCA8C120, 0x14, "Portal.DebugDisableSpawns"),
    ("No upgrade cooldown (turn on BEFORE loading your save)", 0xCA81680, 0x0, "PayableUpgrade.DebugDisableCooldown"),
]


def switch(ti, off):
    addr = f"[[{GA}+{ti:X}]+B8]+{off:X}"
    body = lambda v: ("{$lua}\nif syntaxcheck then return end\n"
                      f'writeBytes("{addr}", {v})\n{{$asm}}\n')
    return "[ENABLE]\n" + body(1) + "\n[DISABLE]\n" + body(0)


# ---- 2 and 3. code patches and hooks: original bytes must match --------------
ORIG = {
    0x1BDE2C0: "48 89 54 24 10",            # Kingdom.get_StoneBuildingUnlocked
    0x1BDD7C0: "48 89 54 24 10",            # Kingdom.get_IronBuildingUnlocked
    0x1A24C6E: "F3 0F 11 80 B8 00 00 00",   # Director.Update: save new clock time
    0x1DDD280: "44 88 4C 24 20",            # Player.UpdateActionState: first instruction
    0x1DCBF40: "4C 89 44 24 18",            # Player.CoinFellFromBag: a coin/gem spilled out of the bag
    0x1DD89D7: "F3 0F 10 80 70 01 00 00",   # Player.SetActionState: read steed walkSpeed
    0x1DD8A94: "F3 0F 10 80 74 01 00 00",   # Player.SetActionState: read steed runSpeed
}
for rva, b in ORIG.items():
    assert img[rva:rva + len(bytes.fromhex(b))] == bytes.fromhex(b), hex(rva)
print("original bytes match:", len(ORIG), "of", len(ORIG))


def always_true(rva):
    """Make a bool getter answer 'yes': mov al,1 / ret."""
    return (f"[ENABLE]\nassert({GA}+{rva:X},{ORIG[rva]})\n{GA}+{rva:X}:\n  db B0 01 C3\n\n"
            f"[DISABLE]\n{GA}+{rva:X}:\n  db {ORIG[rva]}\n")


# time: capture the Director and scale each frame's clock step
TIME_BODY = ["mov [shDirector],rax",
             "movss xmm0,[rsp+7C]",       # this frame's step (in-game hours)
             "mulss xmm0,[shTimeSpeed]",
             "addss xmm0,[rax+B8]",       # + old time
             "movss [rax+B8],xmm0"]       # save
r = 0x1A24C6E
TIME = f"""[ENABLE]
assert({GA}+{r:X},{ORIG[r]})
alloc(shTimeMem,$1000,{GA}+{r:X})
label(shDirector)
label(shTimeSpeed)
registersymbol(shDirector)
registersymbol(shTimeSpeed)

shTimeMem:
""" + "".join(f"  {l}\n" for l in TIME_BODY) + f"""  jmp {GA}+{r + 8:X}

shDirector:
  dq 0
shTimeSpeed:
  dd (float)1

{GA}+{r:X}:
  jmp shTimeMem
  db 90 90 90

[DISABLE]
{GA}+{r:X}:
  db {ORIG[r]}

unregistersymbol(shDirector)
unregistersymbol(shTimeSpeed)
dealloc(shTimeMem)
"""

# player 1 capture + NPC spawner, in Player.UpdateActionState (main thread, every frame)
F_TRANSFORM, F_POSITION = 0x899B790, 0x89CB320          # Component.get_transform, Transform.get_position
F_STRING, F_LOAD, F_INST = 0x1745510, 0x8982660, 0x89B1730
F_ADD = 0x211A420                                          # Wallet.AddCurrency(type, amount)  # il2cpp_string_new, Resources.Load, Object.Instantiate
SPAWNS = [  # (list label, Resources path, as stored in the game's ResourceManager)
    ("Hermit: Baker", "prefabs/characters/hermit baker"),
    ("Hermit: Knight", "prefabs/characters/hermit knight"),
    ("Hermit: Ballista", "prefabs/characters/hermit ballista"),
    ("Hermit: Horn", "prefabs/characters/hermit horn"),
    ("Hermit: Horsekeeper", "prefabs/characters/hermit horsekeeper"),
    ("Hermit: Fire", "prefabs/characters/greece/hermit fire"),
    ("Hermit: Demolisher", "prefabs/characters/egypt/hermitdemolisher"),
    ("Merchant", "prefabs/characters/merchant"),
    ("Vagrant", "prefabs/characters/beggar"),
    ("Building: Baker tower", "prefabs/buildings and interactive/tower baker"),
    ("Building: Baker hermit house", "prefabs/buildings and interactive/hermit house baker"),
]
N = len(SPAWNS)


def player_body(T):
    """T maps function names to call targets (real addresses in CE, stand-ins in the emulator)."""
    def give(sym, ctype, skip):
        return [f"mov eax,[{sym}]", "test eax,eax", f"je {skip}",
                f"mov dword ptr [{sym}],0",                      # clear BEFORE calling
                "mov rcx,[rsp+90]", "mov rcx,[rcx+F0]",           # player.wallet
                "test rcx,rcx", f"je {skip}",
                f"mov edx,{ctype}", "mov r8d,eax", "xor r9d,r9d", f"call {T['add']}",
                f"{skip}:"]
    return [
        "cmp dword ptr [rcx+2A4],0", "jne shPlayerMem_go",      # player 1 only
        "mov [shPlayer],rcx",
        "cmp dword ptr [shSpawnBusy],0", "jne shPlayerMem_go",   # already busy: never re-enter
        "cmp dword ptr [shSpawnIndex],0", "jne shWork",          # anything requested? (compare in
        "cmp dword ptr [shGiveCoins],0", "jne shWork",           #  memory so no register is touched
        "cmp dword ptr [shGiveGems],0", "je shPlayerMem_go",     #  before we've saved them)
        "shWork:",
        "push rcx", "push rdx", "push r8", "push r9", "push rax", "push r10", "push r11",
        "sub rsp,60",                                            # shadow space + locals; keeps 16-byte alignment
        "mov dword ptr [shSpawnBusy],1",
    ] + give("shGiveCoins", 0, "shGiveCoinsDone") + give("shGiveGems", 1, "shGiveGemsDone") + [
        "mov eax,[shSpawnIndex]", "test eax,eax", "je shSpawnDone",
        "mov [rsp+50],eax", "mov dword ptr [shSpawnIndex],0",   # remember, then clear BEFORE spawning
        "mov rcx,[rsp+90]", "xor edx,edx", f"call {T['transform']}",          # player.transform
        "lea rcx,[rsp+30]", "mov rdx,rax", "xor r8d,r8d", f"call {T['position']}",  # -> [rsp+30] = x,y,z
        "movss xmm0,[rsp+30]", "addss xmm0,[shSpawnOffset]", "movss [rsp+30],xmm0",
        "mov qword ptr [rsp+40],0", "mov dword ptr [rsp+48],0",
        "mov dword ptr [rsp+4C],3F800000",                     # rotation = identity (0,0,0,1)
        "movsxd rax,dword ptr [rsp+50]", "dec rax",
        f"cmp rax,#{N}", "jae shSpawnDone",                      # out of range: ignore
        "lea rcx,[shSpawnPaths]", "mov rcx,[rcx+rax*8]", f"call {T['string']}",
        "mov rcx,rax", "xor edx,edx", f"call {T['load']}",
        "test rax,rax", "je shSpawnFail",
        "mov rcx,rax", "lea rdx,[rsp+30]", "lea r8,[rsp+40]", "xor r9d,r9d", f"call {T['inst']}",
        "mov [shLastSpawn],rax", "mov dword ptr [shSpawnResult],1", "jmp shSpawnDone",
        "shSpawnFail:", "mov dword ptr [shSpawnResult],2",
        "shSpawnDone:", "mov dword ptr [shSpawnBusy],0",
        "add rsp,60",
        "pop r11", "pop r10", "pop rax", "pop r9", "pop r8", "pop rdx", "pop rcx",
    ]


r = 0x1DDD280
REAL = {k: f"{GA}+{v:X}" for k, v in (("transform", F_TRANSFORM), ("position", F_POSITION),
                                      ("string", F_STRING), ("load", F_LOAD), ("inst", F_INST), ("add", F_ADD))}
SYMS = ["shPlayer", "shSpawnIndex", "shSpawnOffset", "shSpawnResult", "shLastSpawn", "shSpawnBusy", "shGiveCoins", "shGiveGems"]
PLAYER = (f"[ENABLE]\nassert({GA}+{r:X},{ORIG[r]})\nalloc(shPlayerMem,$1000,{GA}+{r:X})\n"
          + "".join(f"label({l})\n" for l in ["shPlayerMem_go", "shSpawnFail", "shSpawnDone", "shSpawnPaths", "shGiveCoinsDone", "shGiveGemsDone", "shWork"]
                    + SYMS + [f"shPath{i}" for i in range(N)])
          + "".join(f"registersymbol({s})\n" for s in SYMS)
          + "\nshPlayerMem:\n"
          + "".join((f"{l}\n" if l.endswith(":") else f"  {l}\n") for l in player_body(REAL))
          + f"shPlayerMem_go:\n  mov [rsp+20],r9b\n  jmp {GA}+{r + 5:X}\n\n"
          + "shPlayer:\n  dq 0\nshLastSpawn:\n  dq 0\nshSpawnIndex:\n  dd 0\nshSpawnResult:\n  dd 0\n"
          + "shSpawnBusy:\n  dd 0\nshGiveCoins:\n  dd 0\nshGiveGems:\n  dd 0\n"
          + "shSpawnOffset:\n  dd (float)3\nshSpawnPaths:\n"
          + "".join(f"  dq shPath{i}\n" for i in range(N))
          + "".join(f"shPath{i}:\n  db '{p}',0\n" for i, (_, p) in enumerate(SPAWNS))
          + f"\n{GA}+{r:X}:\n  jmp shPlayerMem\n\n[DISABLE]\n{GA}+{r:X}:\n  db {ORIG[r]}\n\n"
          + "".join(f"unregistersymbol({s})\n" for s in SYMS) + "dealloc(shPlayerMem)\n")
PLAYER_BODY = player_body(REAL)[:3]   # just the capture part, for the simple test below

# mount speed: multiply the walk and gallop speeds as SetActionState hands them to Mover.SetSpeed
W, R_ = 0x1DD89D7, 0x1DD8A94
SPEED_W = ["movss xmm0,[rax+170]", "mulss xmm0,[shMountSpeed]"]
SPEED_R = ["movss xmm0,[rax+174]", "mulss xmm0,[shMountSpeed]"]
MOUNT = f"""[ENABLE]
assert({GA}+{W:X},{ORIG[W]})
assert({GA}+{R_:X},{ORIG[R_]})
alloc(shSpeedMem,$1000,{GA}+{W:X})
label(shSpeedRun)
label(shMountSpeed)
registersymbol(shMountSpeed)

shSpeedMem:
""" + "".join(f"  {l}\n" for l in SPEED_W) + f"""  jmp {GA}+{W + 8:X}

shSpeedRun:
""" + "".join(f"  {l}\n" for l in SPEED_R) + f"""  jmp {GA}+{R_ + 8:X}

shMountSpeed:
  dd (float)2

{GA}+{W:X}:
  jmp shSpeedMem
  db 90 90 90
{GA}+{R_:X}:
  jmp shSpeedRun
  db 90 90 90

[DISABLE]
{GA}+{W:X}:
  db {ORIG[W]}
{GA}+{R_:X}:
  db {ORIG[R_]}

unregistersymbol(shMountSpeed)
dealloc(shSpeedMem)
"""

# ---- emulator tests -----------------------------------------------------------
ks = Ks(KS_ARCH_X86, KS_MODE_64)
CAVE, STACK, STOP, VAR = 0x10000, 0x20000, 0x10800, 0x10400


def run(lines, regs, mem=None, floats=None):
    src = []
    for l in lines:
        l = l.replace("[shDirector]", f"qword ptr [{VAR}]").replace("[shPlayer]", f"qword ptr [{VAR}]")
        l = l.replace("[shTimeSpeed]", f"dword ptr [{VAR + 8}]").replace("shPlayerMem_go", "go")
        l = re.sub(r"\+([0-9A-F]+)\]", r"+0x\1]", l)
        src.append(l)
    code = bytes(ks.asm("\n".join(src + ["go:", f"jmp {STOP}"]), CAVE)[0])
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(CAVE, 0x1000); uc.mem_map(STACK, 0x1000)
    uc.mem_write(CAVE, code)
    import struct
    for a, v in (floats or {}).items():
        uc.mem_write(a, struct.pack("<f", v))
    for a, v in (mem or {}).items():
        uc.mem_write(a, v.to_bytes(4, "little"))
    uc.reg_write(X.UC_X86_REG_RSP, STACK + 0x800)
    for k, v in regs.items():
        uc.reg_write(getattr(X, "UC_X86_REG_" + k), v)
    uc.emu_start(CAVE, STOP)
    f = lambda a: struct.unpack("<f", bytes(uc.mem_read(a, 4)))[0]
    q = lambda a: int.from_bytes(uc.mem_read(a, 8), "little")
    return f, q


STEED = STACK + 0x300
for body, off in ((SPEED_W, 0x170), (SPEED_R, 0x174)):
    for mult, want in ((1.0, 4.0), (2.0, 8.0), (0.5, 2.0)):
        src = [l.replace("[shMountSpeed]", f"dword ptr [{VAR + 8}]").replace("+170]", "+0x170]").replace("+174]", "+0x174]") for l in body]
        code = bytes(ks.asm("\n".join(src + [f"jmp {STOP}"]), CAVE)[0])
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.mem_map(CAVE, 0x1000); uc.mem_map(STACK, 0x1000)
        uc.mem_write(CAVE, code)
        import struct as _st
        uc.mem_write(STEED + off, _st.pack("<f", 4.0)); uc.mem_write(VAR + 8, _st.pack("<f", mult))
        uc.reg_write(X.UC_X86_REG_RAX, STEED); uc.reg_write(X.UC_X86_REG_RSP, STACK + 0x800)
        uc.emu_start(CAVE, STOP)
        got = _st.unpack("<f", uc.reg_read(X.UC_X86_REG_XMM0).to_bytes(16, "little")[:4])[0]
        assert abs(got - want) < 1e-6, (off, mult, got)
        assert _st.unpack("<f", bytes(uc.mem_read(STEED + off, 4)))[0] == 4.0   # mount's own value untouched
print("mount speed tests passed: walk and gallop at 1x, 2x, 0.5x")

DIR = STACK + 0x100
for speed, want in ((1.0, 10.5), (0.5, 10.25), (0.0, 10.0), (2.0, 11.0)):
    f, q = run(TIME_BODY, {"RAX": DIR},
               floats={DIR + 0xB8: 10.0, STACK + 0x800 + 0x7C: 0.5, VAR + 8: speed})
    assert abs(f(DIR + 0xB8) - want) < 1e-6 and q(VAR) == DIR, (speed, f(DIR + 0xB8))
P = STACK + 0x200
f, q = run(PLAYER_BODY, {"RCX": P}, mem={P + 0x2A4: 0})
assert q(VAR) == P                                 # player 1 captured
f, q = run(PLAYER_BODY, {"RCX": P}, mem={P + 0x2A4: 1})
assert q(VAR) == 0                                 # player 2 ignored


def test_spawner(index, coins=0, gems=0):
    """Run the spawner with stand-in game functions that check arguments and stack alignment."""
    import struct
    STUB = 0x30000
    names_ = ["transform", "position", "string", "load", "inst", "add"]
    stubs = {n: STUB + i * 0x10 for i, n in enumerate(names_)}
    data = 0x11000                                   # our variables + path table
    sym = {"shPlayer": data, "shLastSpawn": data + 8, "shSpawnIndex": data + 0x10,
           "shSpawnResult": data + 0x14, "shSpawnOffset": data + 0x18, "shSpawnBusy": data + 0x1C,
           "shSpawnPaths": data + 0x20, "shGiveCoins": data + 0x80, "shGiveGems": data + 0x84}
    paths = data + 0x100
    src = []
    for l in player_body({k: hex(v) for k, v in stubs.items()}):
        for s, a in sym.items():
            if f"ptr [{s}]" in l:                       # size already given in the line
                l = l.replace(f"[{s}]", f"[{a:#x}]")
            else:
                q = "qword" if s in ("shPlayer", "shLastSpawn") else "dword"
                l = l.replace(f"[{s}]", f"{q} ptr [{a:#x}]")
        l = l.replace("lea rcx,[shSpawnPaths]", f"mov rcx,{sym['shSpawnPaths']:#x}")
        l = l.replace("shPlayerMem_go", "go").replace(f"cmp rax,#{N}", f"cmp rax,{N}")
        l = re.sub(r"\+([0-9A-F]+)\]", r"+0x\1]", l)
        l = re.sub(r"(rsp),([0-9A-F]+)$", r"\1,0x\2", l)
        l = l.replace("3F800000", "0x3F800000")
        src.append(l)
    code = bytes(ks.asm("\n".join(src + ["go:", f"jmp {STOP}"]), CAVE)[0])
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    for base_, size in ((CAVE, 0x1000), (data, 0x1000), (STACK, 0x2000), (STUB, 0x1000)):
        uc.mem_map(base_, size)
    uc.mem_write(CAVE, code)
    uc.mem_write(STUB, b"\xc3" * 0x100)              # every stand-in just returns
    for i, (_, p) in enumerate(SPAWNS):
        a = paths + i * 0x60
        uc.mem_write(a, p.encode() + b"\0")
        uc.mem_write(sym["shSpawnPaths"] + 8 * i, a.to_bytes(8, "little"))
    uc.mem_write(sym["shSpawnIndex"], index.to_bytes(4, "little"))
    uc.mem_write(sym["shGiveCoins"], coins.to_bytes(4, "little"))
    uc.mem_write(sym["shGiveGems"], gems.to_bytes(4, "little"))
    uc.mem_write(sym["shSpawnOffset"], struct.pack("<f", 3.0))
    PLAYER_OBJ, TRANSFORM, STR, PREFAB, CLONE = STACK + 0x1800, 0x7777, 0x5555, 0x4444, 0x9999
    uc.mem_write(PLAYER_OBJ + 0x2A4, (0).to_bytes(4, "little"))
    WALLET = 0x6666
    uc.mem_write(PLAYER_OBJ + 0xF0, WALLET.to_bytes(8, "little"))
    entry_rsp = STACK + 0x1008                       # function entry: rsp = 16n + 8
    regs_in = {"RCX": PLAYER_OBJ, "RDX": 0x11, "R8": 0x22, "R9": 0x33, "RAX": 0x44, "R10": 0x55, "R11": 0x66}
    for k, v in regs_in.items():
        uc.reg_write(getattr(X, "UC_X86_REG_" + k), v)
    uc.reg_write(X.UC_X86_REG_RSP, entry_rsp)
    log = []
    rd = lambda n: uc.reg_read(getattr(X, "UC_X86_REG_" + n))

    def on_stub(uc_, addr, size, _):
        n = names_[(addr - STUB) // 0x10]
        assert (rd("RSP") + 8) % 16 == 0, f"misaligned stack at {n}"   # aligned before the call
        if n == "transform":
            assert rd("RCX") == PLAYER_OBJ; uc.reg_write(X.UC_X86_REG_RAX, TRANSFORM)
        elif n == "position":
            assert rd("RDX") == TRANSFORM
            uc.mem_write(rd("RCX"), struct.pack("<fff", 10.0, 2.0, 0.0))
            uc.reg_write(X.UC_X86_REG_RAX, rd("RCX"))
        elif n == "string":
            # the fix: by the time spawning starts, the choice is cleared and the lock is held
            assert int.from_bytes(uc.mem_read(sym["shSpawnIndex"], 4), "little") == 0, "not cleared first"
            assert int.from_bytes(uc.mem_read(sym["shSpawnBusy"], 4), "little") == 1, "lock not held"
            got = bytes(uc.mem_read(rd("RCX"), 0x60)).split(b"\0")[0].decode()
            log.append(got); uc.reg_write(X.UC_X86_REG_RAX, STR)
        elif n == "load":
            assert rd("RCX") == STR; uc.reg_write(X.UC_X86_REG_RAX, PREFAB)
        elif n == "add":
            assert rd("RCX") == WALLET and rd("R9") == 0
            assert int.from_bytes(uc.mem_read(sym["shGiveCoins" if rd("RDX") == 0 else "shGiveGems"], 4), "little") == 0, "not cleared first"
            log.append(("add", rd("RDX"), rd("R8") & 0xFFFFFFFF))
        elif n == "inst":
            assert rd("RCX") == PREFAB and rd("R9") == 0
            x, y, z = struct.unpack("<fff", bytes(uc.mem_read(rd("RDX"), 12)))
            rot = struct.unpack("<ffff", bytes(uc.mem_read(rd("R8"), 16)))
            log.append(((x, y, z), rot)); uc.reg_write(X.UC_X86_REG_RAX, CLONE)
        log.append(n)
    from unicorn import UC_HOOK_CODE
    uc.hook_add(UC_HOOK_CODE, on_stub, begin=STUB, end=STUB + 0x100)
    uc.emu_start(CAVE, STOP)
    for k, v in regs_in.items():
        assert rd(k) == v, f"{k} not restored"
    assert rd("RSP") == entry_rsp, "stack not restored"
    rq = lambda a: int.from_bytes(uc.mem_read(a, 8), "little")
    rdw = lambda a: int.from_bytes(uc.mem_read(a, 4), "little")
    assert rq(sym["shPlayer"]) == PLAYER_OBJ and rdw(sym["shSpawnIndex"]) == 0
    assert rdw(sym["shSpawnBusy"]) == 0, "lock not released"
    return log, rq(sym["shLastSpawn"]), rdw(sym["shSpawnResult"])


log, last, res = test_spawner(1)
assert log[2] == "prefabs/characters/hermit baker", log
assert log[5] == ((13.0, 2.0, 0.0), (0.0, 0.0, 0.0, 1.0)), log   # 3 units right of the monarch
assert last == 0x9999 and res == 1
log, last, res = test_spawner(N)
assert log[2] == SPAWNS[-1][1]
log, last, res = test_spawner(0)
assert log == [] and res == 0                    # idle: no calls at all
log, last, res = test_spawner(0, coins=500, gems=25)
assert log == [("add", 0, 500), "add", ("add", 1, 25), "add"], log   # coins then gems, no spawn
log, last, res = test_spawner(1, gems=10)
assert log[0] == ("add", 1, 10) and log[4] == "prefabs/characters/hermit baker", log
log, last, res = test_spawner(N + 5)
assert log == ["transform", "position"] and res == 0   # bad index: no load or spawn
print("hook tests passed: time speed (1, 0.5, 0, 2), player 1 capture,",
      "spawner (arguments, stack alignment, registers restored, idle, bad index), give coins/gems")

# ---- write the table ------------------------------------------------------------
nid = 0


def entry(parent, desc, script=None, addr=None, offs=None, vtype="4 Bytes", header=False):
    global nid
    e = ET.SubElement(parent, "CheatEntry")
    ET.SubElement(e, "ID").text = str(nid); nid += 1
    ET.SubElement(e, "Description").text = f'"{desc}"'
    if header:
        ET.SubElement(e, "Options", moHideChildren="0")
        ET.SubElement(e, "GroupHeader").text = "1"
    elif script:
        ET.SubElement(e, "VariableType").text = "Auto Assembler Script"
        ET.SubElement(e, "AssemblerScript").text = script
    else:
        ET.SubElement(e, "ShowAsSigned").text = "1"
        ET.SubElement(e, "VariableType").text = vtype
        ET.SubElement(e, "Address").text = addr
        if offs:
            o = ET.SubElement(e, "Offsets")
            for x in reversed(offs):
                ET.SubElement(o, "Offset").text = f"{x:X}"
    return e


kids = lambda e: ET.SubElement(e, "CheatEntries")
root = ET.Element("CheatTable", CheatEngineTableVersion="45")
top = ET.SubElement(root, "CheatEntries")

d = kids(entry(top, "Developer switches (tick to turn on)", header=True))
for name, ti, off, _ in SWITCHES:
    entry(d, name, switch(ti, off))

r = 0x1DCBF40
NOSPILL = (f"[ENABLE]\nassert({GA}+{r:X},{ORIG[r]})\n{GA}+{r:X}:\n  db C3\n\n"
           f"[DISABLE]\n{GA}+{r:X}:\n  db {ORIG[r]}\n")
entry(d, "Full bag never spills coins or gems", NOSPILL)

t = kids(entry(top, "Buildings and tech", header=True))
entry(t, "Unlock stone buildings", always_true(0x1BDE2C0))
entry(t, "Unlock iron buildings", always_true(0x1BDD7C0))

tm = entry(top, "Time control (tick, then edit Time speed)", TIME)
k = kids(tm)
entry(k, "Time speed (1 normal, 0.5 slower, 0 frozen, 2 faster)", addr="shTimeSpeed", vtype="Float")
entry(k, "Current time of day (hours)", addr="shDirector", offs=[0xB8], vtype="Float")
entry(k, "Day starts at (hour)", addr="shDirector", offs=[0x24], vtype="Float")
entry(k, "Night starts at (hour)", addr="shDirector", offs=[0x28], vtype="Float")

ms = entry(top, "Mount speed (tick, then switch between walk and gallop)", MOUNT)
entry(kids(ms), "Mount speed multiplier (1 normal, 2 double)", addr="shMountSpeed", vtype="Float")

pl = entry(top, "Player 1 hook: info and spawner (tick, then move your monarch)", PLAYER)
k = kids(pl)
entry(k, "Coin bag capacity (meaning not confirmed yet)", addr="shPlayer", offs=[0xF0, 0x54])
entry(k, "Give coins (type an amount; resets to 0 once given)", addr="shGiveCoins")
entry(k, "Give gems (type an amount; resets to 0 once given)", addr="shGiveGems")
sp = entry(k, "SPAWN (pick from the list; resets to Idle once spawned)", addr="shSpawnIndex")
dd = ET.SubElement(sp, "DropDownList", DisplayValueAsItem="1")
dd.text = "0:Idle\n" + "".join(f"{i + 1}:{label}\n" for i, (label, _) in enumerate(SPAWNS))
entry(k, "Spawn distance (negative = left of you)", addr="shSpawnOffset", vtype="Float")
res = entry(k, "Last spawn result", addr="shSpawnResult")
dd = ET.SubElement(res, "DropDownList", DisplayValueAsItem="1")
dd.text = "0:Nothing yet\n1:Spawned\n2:Not found (load failed)\n"

ET.SubElement(root, "UserdefinedSymbols")
ET.SubElement(root, "Comments").text = (
    "Kingdom Two Crowns. Made for the Unity 6 build whose GameAssembly.dll is "
    "225,393,152 bytes. After a game update, code scripts refuse to turn on, but the "
    "developer switches have no such check, so rebuild the table first.")
ET.indent(root)
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "KingdomTwoCrowns.CT")
ET.ElementTree(root).write(out, encoding="utf-8", xml_declaration=True)
print("wrote", out, "entries:", len(list(ET.parse(out).iter("CheatEntry"))))
