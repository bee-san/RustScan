# Running NSE scripts without Nmap

RustScan runs Nmap's scripts (NSE) [with the Nmap you have installed](nse.md).
This page looks at the alternative: running them in RustScan itself, or shipping
them with it. No code exists for this.

**Short answer: no.** We may not ship the scripts, because their licence does
not fit ours. We could write our own engine for them, but it would have to
replace most of Nmap's 95,000 lines of Lua libraries before it is useful, and
users would still need Nmap for the scripts. Calling Nmap gives the same result
today.

The numbers are from Nmap 7.95 as packaged by Debian. "Need" includes what the
libraries of a script need in turn.

## What a script needs

An NSE script is a Lua program, but only a small part of it is plain Lua.

| Part | Size | What it would take |
| :--- | :--- | :--- |
| Scripts | 609, with 116,000 lines | Nothing, if they run unchanged |
| Lua 5.4 | | [`mlua`](https://crates.io/crates/mlua) (MIT) embeds it. This is the easy part. |
| The engine | | Script rules, dependencies between scripts, many coroutines that wait for the network, `--script-args`, timeouts, and output as text and data |
| Module `nmap`, in C++ | About 30 functions; 608 scripts need it | TCP, UDP, TLS and raw sockets, packet capture, the shared registry, mutexes, and data about the host and its ports |
| Modules `openssl`, `lpeg`, `libssh2` and `lfs`, in C | 46, 31, 4 and 1 scripts need them | Bindings to existing libraries |
| Libraries in Lua, such as `stdnse`, `shortport`, `http` and `smb` | 133, with 95,000 lines | Writing all of them again, see below |

Many scripts also build on Nmap's other results. `shortport`, which decides for
most scripts whether they run on a port, uses the service that version detection
found. RustScan has no version detection, and Nmap's database for it is under
the same licence as the scripts.

### The libraries

Half of the scripts need 16 of them or more. Even with all the modules in C and
C++ done, writing the most used libraries first helps only slowly:

| Libraries written | Lines in Nmap's version | Scripts that could run |
| ---: | ---: | ---: |
| 10 | 3,000 | 52 |
| 20 | 8,400 | 65 |
| 40 | 36,000 | 303 |
| 60 | 55,000 | 465 |
| 133 | 95,000 | 609 |

Two of the largest are also the most wanted: 182 scripts need `http`, and 72
need `smb`, which comes with `msrpc` and `smbauth`. These have grown for over
15 years around the bugs of real servers, and scripts depend on details of how
they behave. A script that runs but misses a vulnerability is worse than one that
does not run.

## The licence

This is our reading and not legal advice.

- Nmap, its libraries and 589 of the 609 scripts are under the [Nmap Public
  Source License](https://nmap.org/npsl/) (NPSL). It is based on version 2 of the
  GPL, but adds terms, and does not allow distributing the code under the plain
  GPL.
- RustScan is under version 3 of the GPL only. That does not allow adding terms
  like these. Nmap's [legal notices](https://nmap.org/book/man-legal.html) also
  say that the NPSL is not directly compatible with the GPL.

| Idea | Possible? |
| :--- | :--- |
| Run the Nmap that the user has installed | Yes, this is what `--nse` does. The NPSL says it does not try to control software that runs a copy the user already has. |
| Ship the scripts or libraries with RustScan | No, not without permission from the Nmap project. |
| Translate them to Rust, or to other Lua | No. A translation is a derivative work, so it has the same licence. |
| Download them when RustScan runs | No. The NPSL names this as a way to include Nmap, at least for installers. |
| Ship only the 14 scripts under a BSD licence | Allowed, but they need the libraries, which are not. |
| Write our own libraries from the public [documentation](https://nmap.org/nsedoc/), and let the user bring the scripts | Probably, if nobody who works on it copies from Nmap's code. |

RustScan could ask the Nmap project for permission. It says that it sometimes
gives it to open source projects. All contributors to RustScan would also have
to agree if that meant changing our own licence.

## The options

1. **Call the installed Nmap.** Done, see [`--nse`](nse.md). Every script works,
   with the libraries it was written for, and updates come with Nmap. It costs
   the start of one Nmap process for each host, which takes a fraction of a
   second.
2. **Our own engine, for scripts the user brings.** The engine and enough of the
   libraries for simple scripts (`stdnse`, `shortport`, `comm` and the sockets of
   `nmap`) would be the first step, and would run 44 of the 609 scripts.
   After that comes `http`. This never ends, because Nmap keeps changing its
   libraries. The scripts still come from an Nmap installation, so in most cases
   Nmap is there to run them.
3. **Better scripts of our own.** RustScan already runs [scripts in any
   language](scripting.md). If something is missing, a new script under our own
   licence is a few dozen lines, not a new engine.

## Recommendation

Keep option 1, and use option 3 for checks that should work without Nmap. Option
2 is only worth another look if the Nmap project gives permission to ship its
libraries. What is left then is the engine and the modules in C and C++, which
is a project of its own, but one with an end.
