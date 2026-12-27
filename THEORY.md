# Threat Economics, Galactic Algorithms, and the Primacy of Operational Hygiene

## Abstract
Periodic media cycles surrounding artificial intelligence and quantum computing frequently conflate *asymptotic theoretical results* with *practical cryptanalytic breaks*. This document examines the mathematical boundaries between symmetric and asymmetric cryptography, clarifies the distinction between formal complexity reductions and real-world attack feasibility ("galactic algorithms"), and formalizes the **Idiot-in-the-Middle (IitM)** threat model as the primary driver of systemic compromise in modern software engineering.

---

## 1. Asymmetric Structure vs. Symmetric Diffusion

A recurring misconception in public discourse is that advancements in machine learning or quantum algorithms threaten all cryptographic primitives uniformly. In reality, cryptanalytic vulnerability is strictly governed by underlying algebraic structure:

1. **Asymmetric Cryptography (Structured Hardness):**
   * Algorithms such as **RSA** (integer factorization), **ECC** (elliptic curve discrete logarithm), and structured lattice schemes like **ML-KEM / Kyber** (Module-LWE) [1] rely on rich algebraic structures (rings, modules, finite fields) to enable public-key operations.
   * Because these primitives possess mathematical symmetry, quantum algorithms (e.g., Shor's algorithm, quantum lattice sieving) can exploit structural properties to achieve polynomial or sub-exponential speedups over brute force, while AI-assisted heuristics continue to explore novel mathematical reductions.

2. **Symmetric Cryptography (Unstructured Pseudo-Randomness):**
   * Modern block ciphers such as **AES-256** and **Kuznyechik (GOST R 34.12-2015)** are designed as pseudo-random permutations utilizing substitution-permutation networks (SPNs) to maximize confusion and diffusion.
   * Because well-designed symmetric ciphers lack exploitable algebraic structure, machine learning models cannot infer predictive patterns from ciphertext-plaintext pairs.
   * Under a fault-tolerant quantum adversary, **Grover's algorithm** [3] provides at most a quadratic speedup for unstructured search, reducing the effective security level of a $2^{256}$ keyspace to $2^{128}$ operations—a bound that remains thermodynamically infeasible to exhaust.

---

## 2. Asymptotic Complexity and "Galactic Algorithms"

In academic cryptography, an algorithm is formally classified as "broken" if an attack requires strictly fewer operations than exhaustive key search (e.g., $2^{254}$ vs. $2^{256}$). While crucial for foundational research, such milestones are frequently misinterpreted outside peer-reviewed literature due to hidden asymptotic constants.

### The Fallacy of Quasi-Polynomial Headlines
Consider recent AI-assisted mathematical discoveries in **structured lattice cryptography** (Ring-LWE and Module-LWE):
* While a quasi-polynomial quantum algorithm may demonstrate slower asymptotic security growth as the ring degree $n \to \infty$, standardized parameters (such as NIST's ML-KEM-512, where $n = 256$ is fixed and security scales via module rank $k$) operate far outside the asymptotic crossover regime.
* As verified by independent academic reviews (e.g., the Cryptography Incident Review Group, CIRG [4]), executing such attacks against real-world parameters still requires upwards of $2^{1000}$ quantum operations.

In computer science, methods whose asymptotic superiority manifests only at problem sizes exceeding physical cosmic limits are termed **galactic algorithms**. Conflating a $2^{1000}$-operation quantum algorithm with a practical threat to TLS 1.3 or banking infrastructure ignores basic physical constraints, such as the Landauer limit on minimum energy dissipation per bit erasure.

---

## 3. Threat Economics and Adversary ROI

Practical information security is governed by **attacker return on investment (ROI)**. A rational adversary evaluates expected utility $U$ against attack expenditure $C_{\text{attack}}$:

$$U = P(\text{success}) \cdot V_{\text{asset}} - C_{\text{attack}}$$

Where $V_{\text{asset}}$ is the value of the compromised target. 

* **Cryptanalytic Path:** Developing or operating a planetary-scale quantum computer to break a single session key yields $C_{\text{attack}} \to \infty$, resulting in strictly negative utility ($U \ll 0$).
* **Implementation & Human Path:** Acquiring leaked credentials from version control, exploiting exposed unauthenticated services, or leveraging social engineering yields $C_{\text{attack}} \approx 0$ with $P(\text{success}) \to 1$.

Consequently, adversaries systematically bypass mathematical primitives entirely rather than attempting to invert them.

---

## 4. Formalizing the "Idiot-in-the-Middle" (IitM) Vector

To bridge the gap between theoretical threat modeling and empirical incident response, we define **Idiot-in-the-Middle (IitM)** as any state transition in a software lifecycle where an authorized actor inadvertently invalidates cryptographic guarantees through configuration or procedural negligence.

Common IitM primitives include:
1. **Key Material Leakage:** Committing high-entropy secrets (API tokens, asymmetric private keys, symmetric master keys) to distributed version control systems, rendering keyspace size irrelevant.
2. **Access Control Nullification:** Deploying permissive filesystem masks (`0777`) or binding internal stateful services (e.g., Redis, PostgreSQL, Elasticsearch) to wildcard network interfaces (`0.0.0.0/0`) without transport or identity verification.
3. **Authentication Bypass Persistence:** Introducing temporary conditional flags (`TODO`, `FIXME`, debug tokens) that disable verification mechanisms in production environments. <!-- fvk:ignore -->

---

## 5. Conclusion

Academic research into post-quantum cryptography, formal verification (e.g., Lean 4), and AI-driven theorem proving remains vital as an early-warning mechanism—historical precedents (such as MD5 and SHA-1) demonstrate that theoretical weaknesses can eventually be refined into practical attacks over decades.

However, for contemporary engineering organizations, allocating defensive resources toward speculative "galactic" cryptanalysis while neglecting deterministic secret management is a severe misallocation of capital. Effective security posture requires **crypto-agility** at the architectural layer paired with automated, zero-trust enforcement (**pre-commit hooks, CI/CD static analysis, and automated secret rotation**) at the developer boundary.

---

## References

[1] National Institute of Standards and Technology, "Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)," U.S. Dept. of Commerce, Washington, DC, USA, FIPS PUB 203, Aug. 2024. [Online]. Available: https://doi.org

[2] P. W. Shor, "Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer," *SIAM J. Comput.*, vol. 26, no. 5, pp. 1484–1509, Oct. 1997.

[3] L. K. Grover, "A Fast Quantum Mechanical Algorithm for Database Search," in *Proc. 28th Annu. ACM Symp. Theory Comput. (STOC)*, Philadelphia, PA, USA, May 1996, pp. 212–219.

[4] Cryptography Incident Review Group (CIRG), "Statement 1: Initial Assessment of Anthropic's Findings on Lattice Cryptography," Nov. 30, 2026. [Online]. Available: https://cirg.org

[5] R. J. Lipton and K. W. Regan, *People, Problems, and Proofs: Essays from Gödel's Lost Letter: 2010–2013*. Berlin, Germany: Springer, 2013.

[6] R. Landauer, "Irreversibility and Heat Generation in the Computing Process," *IBM J. Res. Dev.*, vol. 5, no. 3, pp. 183–191, Jul. 1961.

[7] R. Anderson, "Why Information Security Is Hard—An Economic Perspective," in *Proc. 17th Annu. Comput. Secur. Appl. Conf. (ACSAC)*, New Orleans, LA, USA, Dec. 2001, pp. 358–365.

# ForgottenVaultKeys v1.0.0 — Practical 2D Secret Scoring

The v1.0.0 scanner adds deterministic pre-filtering, provider-prefix handling,
length-aware entropy and source-context features. These stages are deliberately
ordered: predictable identifiers are filtered before statistical work, and
known provider markers are removed before entropy and bigram scoring.

## 8. Deterministic candidate reduction

A candidate is first checked against structural noise patterns. UUIDv4 strings
and standalone 40- or 64-character hexadecimal digests (including `sha256:`
forms) are not sent to entropy scoring. Integrity/checksum fields in common
package-manager lockfiles are also excluded from the entropy candidate path.
SVG path geometry is skipped for the same reason: its high character diversity
is generated by vector coordinates, not by credential material.

This pre-filter is intentionally narrow. It does not suppress all content in a
lockfile, and deterministic credential rules (for example AWS access-key
identifiers and private-key headers) remain active independently of entropy.

## 9. Provider prefix normalization

For recognized token formats, the provider marker is removed before the
statistical model sees the payload. The current prefix set includes GitHub
`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`; AWS `AKIA`; OpenAI-style
`sk-` and `sk-proj-`; Slack `xox[baprs]-`; npm `npm_`; GitLab `glpat-`; Hugging
Face `hf_`; and the common JWT header marker `eyJ`.

Let `s` be the original candidate and `p(s)` the candidate after one recognized
prefix is removed. Entropy and bigram scoring are evaluated on `p(s)`, not on
`s`. The original source line is retained only long enough to generate a
one-way finding fingerprint and a redacted diagnostic snippet.

## 10. Length-normalized Shannon entropy

For a payload of length \(L\), let \(p_i\) be the relative frequency of its
\(i\)-th distinct character. Shannon entropy per character is

\[
H(s) = -\sum_i p_i\log_2(p_i).
\]

For candidates with \(L\ge 2\), FVK also computes the requested length-aware
normalization:

\[
H_{norm}(s) = \frac{H(s)}{\log_2(L)}.
\]

The normalized score complements, rather than replaces, the raw entropy value.
The default decision gate is:

- ordinary candidate: \(H\ge 4.6\), or \(L\ge 12\), \(H\ge 3.0\) and
  \(H_{norm}\ge 0.72\);
- candidate in a sensitive source context: \(L\ge 10\), \(H\ge 2.8\) and
  \(H_{norm}\ge 0.64\).

The normalized gate does not imply that every short string is a secret. The
minimum lengths and raw entropy floors are explicit safeguards against treating
short identifiers as sufficiently informative statistical samples.

## 11. Bigram plausibility and context

The second axis is a first-order character-bigram plausibility score. After
removing non-alphanumeric separators and lowercasing the payload, adjacent
character pairs are assigned heuristic log2 scores. The current baseline uses
`-2.35` for common English bigrams, `-5.30` for less common alphabetic pairs,
and `-5.65` for unseen/non-alphabetic pairs. The mean score is compared with a
configurable threshold (default `-4.45`). A locally trained, repository-specific
Dirichlet-Multinomial profile may refine known bigram scores; it remains on the
local machine and is not uploaded.

When Python AST or assignment context identifies a variable/key/keyword such as
`secret`, `token`, `password`, `dsn`, `api_key` or `credential`, FVK relaxes the
normalized-entropy floor slightly and adjusts the Markov decision threshold.
For Python files, the context is extracted using the standard-library `ast`
module; text formats use a conservative assignment-pattern fallback.

This is a deterministic heuristic classifier, not a cryptographic test, a
trained general-purpose language model, or a proof that a repository is free
from secrets. Its thresholds should be calibrated against labelled examples
from the repository where it will be used.

## 12. Operational invariants

The detector uses only Python's standard library. The project configuration is
read with `tomllib` where available (Python 3.11+) and an intentionally small
stdlib fallback parser on Python 3.9–3.10. The fallback supports the `.fvk.toml`
subset documented in README; it is not marketed as a complete TOML parser.

Large trees can be scanned with a bounded `ProcessPoolExecutor`; the default
parallel threshold is 128 files and the automatic worker count is capped at
eight. Files with NUL bytes, known binary extensions, invalid UTF-8 or sizes
above the configured limit are skipped. An unreadable file or failed Git
operation is an error, never a successful clean scan.

A baseline stores SHA-256 finding fingerprints only. A hash is not encryption;
weak or guessable source values may remain susceptible to offline guessing.
Human/JSON snippets are redacted and SARIF reports contain relative locations,
rule metadata and fingerprints, not the matched credential value.
