# A Lightweight MITM Proxy To Prevent Exfiltration

###

This is completely experimental work in progress. If it breaks, you get to keep both pieces.

### Inspiration

This was originally inspired by OpenBSD pf, OpenBSD proxies, unveil()/pledge(), and privilage seperation - however Seoul does not support ACPI sufficently to boot OpenBSD and thus the project was moved to Alpine.
To keep the TCB small, s6 is used for the init system.

### Purpose

There have been many supply chain attacks recently wherein trusted software would download poisoned updates.
The features of this proxy are:

1. Run as an unprivilaged user and have the firewall redirect to this proxy on localhost
2. Prevent API key secret exfiltration.

- Do not place real static API keys on the end user's workstation.
- Work with API keys, like SigV4, that are dynamic.
- Uses canary API keys instead that are replaced in the proxy.
- The canary API keys are used so that some random process cannot abuse the API key substitution.
- Strip extra headers.
- Do not put a root key for decryption in the proxy process, but rather a leaf certificate.

3. Prevent exfiltration via DNS by intercepting port 53, and 853.
4. Make it difficult to insert arbitrary code into the process. Thus why it is Rust rather than Java or Python.
5. Reduce software for Living Off Of The Land (Python, curl and so forth).
6. Use Landlock/Seccomp to lock down the process.
7. Do not use glibc in order to keep the TCB small(er).

### Environmment

This is meant to be run on a SculptOS Seoul VMM in an Alpine Linux environment with s6, per developer, and not as a network firewall proxy.
The overall architecture is meant to be:

- A development workstation with the GUI
- The actual agents, builds and local repositories are in many other Seoul VMMs.
- A yubikey or secure enclave is used to store the ssh private key.
- The IDE is assumed to be Zed.

### To Do

- Lots of testing to see if this idea works
- A custom build of BusyBox to eliminate more Living Off Of The Land tools.
- Many of the shell scripts are incomplete or the workflow needs to be reworked. For instance certificate generation and lookup tables can be created on a seperate Seoul VMM, with a shared VFS directory.
- More to come on these, but this project does not address:
  - Attacks which use local offensive agents to leverages API keys to explore internally and attempt lateral movement or privilege escalation.
  - Zero Trust and OS hardening.
  - Isolating the rest of the build and development environment.
  - Honeypots and Tarpits (Traditional or tailored to LLMs).
