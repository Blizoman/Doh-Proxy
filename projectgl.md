# Project-Guidelines
Shared rules for the projects of the [NES@FIT](https://git.fit.vutbr.cz/NESFIT) courses below. Your task is to implement the network application described by the assignment; each assignment lives in its own repository and adds the project-specific requirements.

| Course | Full name                                       | Project repositories                                                                                                      | Responsible instructor |
|--------|-------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------|------------------------|
| IPK    | Computer Communications and Networks            | [IPK-Project1](https://git.fit.vutbr.cz/NESFIT/IPK-Project1), [IPK-Project2](https://git.fit.vutbr.cz/NESFIT/IPK-Project2) | pluskal@vut.cz         |
| ISA    | Network Applications and Network Administration | [ISA-Project](https://git.fit.vutbr.cz/NESFIT/ISA-Project)                                                                | pluskal@vut.cz         |

> [!WARNING]
> All communication regarding project assignments MUST be held in issues in the respective project repositories.
> Questions sent via the Moodle forum, e-mail, or any other channel will not be answered and may remain entirely without reaction.

## Table of Contents

- [Interpretation Rules](#interpretation-rules)
- [Languages and Environment](#languages-and-environment)
- [Build](#build)
- [Execution](#execution)
- [Testing](#testing)
- [Repository](#repository)
- [Submission](#submission)
- [README.md](#readmemd)
- [Instructors](#instructors)
- [Evaluation](#evaluation)
- [Project References](#project-references)
- [Credits](#credits)

## Interpretation Rules
This document uses `MUST` / `MUST NOT` for mandatory requirements, `SHOULD` / `SHOULD NOT` for strong recommendations, and `MAY` for optional behavior.

An assignment MAY tighten any rule of this document (for example restrict the languages or name the executable) and MAY override a rule only by saying so explicitly. Where neither this document nor the assignment defines a behavior, you MAY choose it, but you MUST document the decision in `README.md`.

## Languages and Environment
All projects are built, run, and evaluated on the reference virtual machine (`x86_64-linux`) with the development environment from the [dev-envs](https://git.fit.vutbr.cz/NESFIT/dev-envs) repository. Its [VM quick start](https://git.fit.vutbr.cz/NESFIT/dev-envs#vm-quick-start-qemu) gives you the same machine locally.

Supported languages and the corresponding `devShell` names (an assignment MAY restrict the set; the authoritative list is the [dev-envs README](https://git.fit.vutbr.cz/NESFIT/dev-envs#devenvs)):

| Language              | `devShell` |
|-----------------------|------------|
| C (C17) / C++ (C++20) | `c`        |
| C#                    | `csharp`   |
| Common Lisp (SBCL)    | `clisp`    |
| Go                    | `go`       |
| Java                  | `java`     |
| Python                | `python`   |
| Rust                  | `rust`     |
| Zig                   | `zig`      |

* For C and C++, the compiler is GCC (`cc`, `gcc`, `c++`, and `g++` all resolve to it; `clang` is not provided). Your `Makefile` SHOULD pass `-std=c17` or `-std=c++20` explicitly, because the GCC default is `gnu17`/`gnu++17`, and SHOULD build with `-Wall -Wextra` without warnings.
* Any library MAY be used unless the assignment says otherwise. Downloads by the language's package manager (for example NuGet) MAY be used; the `Makefile` and the program MUST NOT implement their own download logic.
* If a language or a test dependency is missing, you MAY open a PR to `dev-envs` following [its instructions](https://git.fit.vutbr.cz/NESFIT/dev-envs/src/branch/main/nix/devShells/README.md). Approval requires a technical justification and is not automatic. Your `Makefile` MUST work with the unmodified environment.
* The environment evolves during the semester and evaluation uses its current `main`. You SHOULD watch the `dev-envs`, guidelines, and assignment repositories in Gitea (the **Watch** button, with e-mail notifications enabled), and your `README.md` MUST record the `dev-envs` commit you tested against (`git -C dev-envs rev-parse HEAD`), so that an environment change can be told from a project defect.
* The reference machine has Internet access. The program runs with super-user privileges only when the nature of the assignment requires it (for example raw sockets) and the assignment says so; otherwise it runs unprivileged and MUST NOT require elevated privileges.

Code SHOULD be idiomatic and follow the language's native paradigm, for example:
* C: procedural code split into modules, with clear ownership and release of every resource;
* C++: RAII for every resource; `std::string` and standard containers instead of manually managed buffers; where dynamic allocation is still needed, `std::unique_ptr` rather than raw owning pointers with `new`/`delete`;
* C#, Java: object-oriented design;
* Go: packages and interfaces, errors returned as values, `panic` only for programming errors;
* Rust: ownership-based design, `Result`-based error handling, no `unwrap()` on paths reachable by user input;
* Zig: explicit allocators and error unions;
* Python: PEP 8, modules or packages, exceptions for error handling;
* Common Lisp: packages, CLOS where objects fit, the condition system for errors.

## Build

Evaluators run `make NixDevShellName`, enter the printed `devShell`, and run `make` there. The project MUST build and run in that `devShell`.

* A root-level `Makefile` MUST be provided.
* `make NixDevShellName` MUST print exactly one `devShell` name from the table above; the stripped `stdout` is used.
* `make` MUST produce the executable named by the assignment in the repository root, as a standalone executable file (`chmod +x`). It SHOULD be self-contained:
  * C/C++: a binary that runs without additional runtime setup;
  * C#: `dotnet publish --self-contained true`, ideally with `-p:PublishSingleFile=true`, called from a phony target;
  * Go, Rust, Zig: a single statically linked binary;
  * Java: a runnable JAR plus an executable launcher script in the repository root;
  * Python, Common Lisp: a launcher script with a shebang MAY be used if it works inside the `devShell` without further setup.
  * a launcher script MUST `exec` the runtime so that signals sent to `./<executable>` reach the program and its exit code is the program's.
* `make test` MUST run your automated tests (see [Testing](#testing)).

## Execution
Evaluators run `./<executable> ARGUMENTS` from the repository root inside the same `devShell`, non-interactively: `stdin` is fed from files or pipes, `stdout` and `stderr` are captured separately, the exit code is checked, and timeouts are enforced. No other preparation is done, so the program MUST NOT need environment variables, configuration files, additional `make` targets, or interactive input unless the assignment says so.

The program MUST:
* implement the assignment's command-line interface exactly as specified (synopsis plus option list; additional optional parameters MAY be added) and accept arguments in any order unless the assignment says otherwise;
* treat the value `-` as `stdin` or `stdout` wherever the assignment allows a file or a stream, and default to the stream when the argument is omitted, unless the assignment says otherwise;
* reproduce the assignment's execution examples exactly;
* print usage on `-h` / `--help` to `stdout` and exit with `0`; on invalid or missing arguments exit non-zero with an understandable message on `stderr`;
* write program output to `stdout` and everything else (information, debugging, errors) to `stderr`; when `stdout` carries data, it MUST contain nothing else;
* exit with `0` on success and non-zero on failure, and SHOULD use meaningful exit codes for different error types[^sysexits][^exit_codes];
* not depend on the working directory beyond resolving user-given relative paths, and not create files the user did not ask for;
* handle `SIGINT` and `SIGTERM` at any moment: terminate promptly, release resources, and remove temporary files;
* never crash (for example `SIGSEGV`, division by zero) or hang; automated tests enforce timeouts;
* release operating system resources in every language (no unclosed file descriptors or sockets, no leaked threads or goroutines); in languages without garbage collection (C, C++, Zig, `unsafe` Rust) also manage memory correctly (no leaks, no use after free).

Source code, documentation, and program output MUST be valid UTF-8 text, and source code comments MUST be in English. Source code MUST be split into meaningful modules and functions; monolithic single-file solutions are not acceptable. Platform-dependent behavior MUST be marked as such in the code.

## Testing
* You MUST provide your own automated tests, run by `make test`, using the language's native testing framework where one exists. They SHOULD cover all functionality required by the assignment, normal behavior and edge cases alike. Tests created with AI assistance MUST be marked ([AI-USAGE.md](AI-USAGE.md)).
* The testing section of `README.md` MUST make the tests reproducible: what was tested, why, how, in which environment (topology, software versions, the `dev-envs` commit), and with which inputs, expected outputs, and actual outputs. Raw inputs and outputs alone are not enough. Textual output SHOULD be preferred over screenshots. If a comparable tool exists, a brief comparison SHOULD be included.

## Repository
* You MUST develop in a **private** Git repository on the faculty [Gitea](https://git.fit.vutbr.cz/) with a history of multiple commits; commit messages SHOULD follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
* You MUST grant **Read** access to every instructor of your course listed in [Instructors](#instructors). Instructors use it to verify authorship and implementation history; Read is sufficient.
* The archive submitted to IS VUT is the basis for evaluation. The repository accompanies it and takes no precedence, so technical difficulties on the Gitea side do not affect your score.

## Submission
Upload exactly one ZIP archive named `xlogin99.zip` (or `123456.zip` with your personal number if you have no login) to the IS VUT submission slot of the course. Submissions after the deadline or via any other channel are ignored.

The archive MUST:
* extract with `unzip` in the reference environment without errors or warnings;
* contain your repository contents: all source code and stand-alone libraries needed to build and run, and in the root a working `Makefile`, `README.md`, `LICENSE` (a license of your choice), and `CHANGELOG.md` listing the implemented functionality and known limitations (or stating explicitly that none are known);
* contain no build artifacts, `.git` directory, temporary files, or nested archives.

Source code and libraries SHOULD be placed in language-appropriate subdirectories. Before submitting, verify that the project builds in the reference environment and that the mandatory file names are correct.

## README.md

`README.md` is written in Czech, Slovak, or English and MUST contain at least:
* a short project overview;
* build and run instructions;
* a description of the implemented features and behavior, and of the design decisions behind them;
* the testing section described in [Testing](#testing);
* known limitations (or an explicit statement that none are known);
* a `Use of AI` section as required by [AI-USAGE.md](AI-USAGE.md) (or an explicit statement that no AI tool was used);
* references and sources used, cited according to the [faculty citation guidelines](https://www.fit.vut.cz/study/theses/citations/.en).

Code adopted from elsewhere MUST be used according to its license and marked in the source together with its author. Avoid plagiarism in either direction. The use of AI tools is governed by [AI-USAGE.md](AI-USAGE.md): AI MAY support research, documentation, the `Makefile`, and tests, but MUST NOT write or refactor the core of the solution, and every use MUST be marked.

## Instructors
Grant **Read** access to your repository to every instructor of your course. The lists are updated at the start of each semester from the course pages.

IPK ([course page](https://www.fit.vut.cz/study/course/294147/.cs)):

| Gitea login                                       | Name             |
|---------------------------------------------------|------------------|
| [pluskal](https://git.fit.vutbr.cz/pluskal)       | Jan Pluskal      |
| [rysavy](https://git.fit.vutbr.cz/rysavy)         | Ondřej Ryšavý    |
| [isafar](https://git.fit.vutbr.cz/isafar)         | Miroslav Šafář   |
| [veselyv](https://git.fit.vutbr.cz/veselyv)       | Vladimír Veselý  |
| [ivondracek](https://git.fit.vutbr.cz/ivondracek) | Martin Vondráček |
| [izavrel](https://git.fit.vutbr.cz/izavrel)       | Jan Zavřel       |

ISA ([course page](https://www.fit.vut.cz/study/course/ISA/.cs)):

| Gitea login                                       | Name             |
|---------------------------------------------------|------------------|
| [mgregr](https://git.fit.vutbr.cz/mgregr)         | Matěj Grégr      |
| [matousp](https://git.fit.vutbr.cz/matousp)       | Petr Matoušek    |
| *not yet on Gitea*                                | Radek Hranický   |
| *not yet on Gitea*                                | Jakub Kuzník     |
| [inovak.m](https://git.fit.vutbr.cz/inovak.m)     | Michal Novák     |
| [pluskal](https://git.fit.vutbr.cz/pluskal)       | Jan Pluskal      |
| *not yet on Gitea*                                | Libor Polčák     |
| [isafar](https://git.fit.vutbr.cz/isafar)         | Miroslav Šafář   |
| [veselyv](https://git.fit.vutbr.cz/veselyv)       | Vladimír Veselý  |
| [izavrel](https://git.fit.vutbr.cz/izavrel)       | Jan Zavřel       |

An instructor marked *not yet on Gitea* gets an account at their first login to git.fit.vutbr.cz; the login will be filled in here once it exists, so watch this repository.

## Evaluation
Every project is evaluated in two steps:

1. **Automated evaluation.** Every submission is evaluated by automated tests in the reference environment. The result is the input for the defence, not the final grade.
2. **Oral defence.** Every project is defended in person by its author, who MUST explain and justify the design, the implementation, the tests, and the documentation. The final number of points is assigned after the defence.

A project that received full points from the automated evaluation MAY still be awarded 0 points if the student does not defend it. The point scale, deadlines, and the registration and timing of the defence are defined in the assignment, the course card, and IS VUT.

Besides the functionality tested automatically, the evaluation covers compliance with this document: build and execution in the `devShell`, correct file names and placement, code structure and resource handling, and a `README.md` that is sufficiently detailed, correctly cited, and backed by complete and credible testing evidence.

A submission is unacceptable if the project cannot be built, executed, or tested; if the program crashes; if the solution does not comply with the assignment; or in case of plagiarism or use of AI tools in violation of [AI-USAGE.md](AI-USAGE.md), which also starts the disciplinary process.

An assignment MAY offer a **dry run**: submitting to IS VUT before the final deadline (typically one week) yields a threshold result without further comments, most importantly whether the solution compiled and started in the reference environment. Its purpose is early detection of submission mistakes that would otherwise result in 0 points; it has no effect on the final evaluation and gives no guarantee for it.

## Project References
* IPK: [IPK-Project1](https://git.fit.vutbr.cz/NESFIT/IPK-Project1), [IPK-Project2](https://git.fit.vutbr.cz/NESFIT/IPK-Project2), [IPK-Examples](https://git.fit.vutbr.cz/NESFIT/IPK-Examples)
* ISA: [ISA-Project](https://git.fit.vutbr.cz/NESFIT/ISA-Project)

## Credits
This document was extracted from `https://git.fit.vutbr.cz/NESFIT/IPK-Projects-2024/src/branch/master/README.md`, originally written for IPK by Daniel Dolejška `<dolejska@fit.vut.cz>` and Vladimir Vesely `<vesely@fit.vut.cz>`, and generalized to all NES@FIT course projects (IPK, ISA) in 2026.

[^sysexits]: https://man7.org/linux/man-pages/man3/sysexits.h.3head.html
[^exit_codes]: https://tldp.org/LDP/abs/html/exitcodes.html
