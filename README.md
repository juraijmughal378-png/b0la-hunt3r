<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:000000,50:7a0000,100:D4AF37&height=220&section=header&text=B0LA-HUNT3R&fontSize=70&fontColor=FFD700&animation=fadeIn&desc=No%20proof%2C%20no%20finding.&descSize=22&descAlignY=75" alt="B0LA-HUNT3R banner"/>
</p>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=20&duration=2500&pause=800&color=FF3860&center=true&vCenter=true&width=750&lines=Verification-first+BOLA+agent;One+account+reads+another%27s+private+data%3F;Prove+it.+Then+report+it.;Hunt+the+monsters%2C+become+the+dragon." alt="Typing SVG"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.23%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go"/>
  <img src="https://img.shields.io/badge/tests-11%2C960-brightgreen?style=for-the-badge" alt="Tests"/>
  <img src="https://img.shields.io/badge/CLI-206_commands-FF3860?style=for-the-badge" alt="CLI"/>
  <img src="https://img.shields.io/badge/license-MIT-D4AF37?style=for-the-badge" alt="MIT"/>
</p>

> [!IMPORTANT]
> **Most scanners guess. B0LA-HUNT3R proves.** A finding is reported only when a deterministic check confirms one identity actually received another identity's private data — packaged as a replayable evidence pack.

## 🐲 Live on Kali Linux

<p align="center"><img src="docs/menu-demo.png" width="900" alt="B0LA-HUNT3R Kali menu"></p>
<p align="center"><img src="docs/analysis-demo.png" width="900" alt="B0LA-HUNT3R analysis output"></p>
<p align="center"><img src="docs/verdicts-demo.png" width="900" alt="B0LA-HUNT3R verdicts output"></p>

## 🚀 Install on Kali Linux

```bash
git clone https://github.com/juraijmughal378-png/b0la-hunt3r.git
cd b0la-hunt3r
chmod +x install.sh
./install.sh        # press 1
b0la-hunt3r menu    # select [1]-[16], 0 to exit
```

Try the bundled sample: menu **[1]** → `examples/sample-export.json`

## 🎯 The problem

Broken Object Level Authorization (BOLA / IDOR) is the #1 API risk. Account A changes an ID in the URL and reads account B's data. Scanners flag "possible IDOR" everywhere — and drown you in false positives.

## ✅ The proof engine

```mermaid
flowchart LR
    A[2-3 provisioned accounts] --> B[Record each identity]
    B --> C[Ownership map]
    C --> D[Cross-identity replay]
    D --> E{Deterministic oracle}
    E -->|private data received| F[CONFIRMED + evidence pack]
    E -->|no private data received| G[No finding reported]
```

- 🪤 **Canary objects** — unique markers planted per identity, so a leak is undeniable
- 🔁 **Cross-identity replay** — A's requests replayed as B, bound to the exact object
- ⚖️ **Deterministic oracle** — CONFIRMED only on real private-data receipt, never on status codes alone
- 📦 **Evidence packs** — replayable, Ed25519-signable, with fix recommendations
- 🤖 **ML ranking** — gradient boosting orders what to test first; the oracle still decides

## 🏆 Live proofs (not claims)

| Target | Attack | Result |
|---|---|---|
| OWASP crAPI | Read BOLA | ✅ CONFIRMED |
| OWASP Juice Shop | Write BOLA | ✅ CONFIRMED |
| OWASP Juice Shop | BFLA (admin function) | ✅ CONFIRMED |
| OWASP Juice Shop | Third-party delete | ✅ CONFIRMED |

## 🧰 Inside

206 CLI commands · 224 internal packages · 11,960 Go tests · permutation planner + coverage accounting + coverage-diff regression gate + coverage-trend flapping detection + passive telemetry BOLA join + false-positive triage for Autorize-style flags + normalisation audit (private paths never stripped) + mutation confirmation audit (marker/state effect only, HEAD/OPTIONS spec behaviour never a finding) · GraphQL paths · BFLA · mass assignment · JWT inventory · exposure detection · SARIF/HTML/Markdown reports · Autorize comparison harness · Python reference implementation (202 tests)

## 🗓️ The build

Built daily, 3 focused hours a day, Dec 2026 – Jan 2027. Research first, every day. Phase 2 grows it into a full verification-first penetration-testing tool.

> [!WARNING]
> Authorised testing only — your own systems, or targets where you hold written permission.

## 👤 Author

**Juraij Sadaqat (Dr4g0n J)** — web application penetration tester, Muzaffarabad, Pakistan.
[Portfolio](https://juraijmughal378-png.github.io/juraij-cyber-portfolio/) · [GitHub](https://github.com/juraijmughal378-png)

<p align="center"><b>🐉 Hunt the monsters, become the dragon.</b></p>
