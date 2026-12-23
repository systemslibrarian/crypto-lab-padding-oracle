# crypto-lab-padding-oracle

## What It Is

`crypto-lab-padding-oracle` is a browser-based interactive demonstration of the **CBC padding oracle attack** (Vaudenay 2002) — a chosen-ciphertext attack that recovers the plaintext of CBC ciphertext accepted under the oracle's key, without recovering that key, using only observable padding validity. All cryptographic operations use the browser's native WebCrypto API: real AES-128-CBC encryption with PKCS#7 padding, real AES-256-GCM for the AEAD defense demo, and real padding validation on queries that reach CBC decryption; the Encrypt-then-MAC server rejects modified ciphertext before that check. The attack exploits CBC combined with observable padding behavior, not a weakness in AES itself. In the **Challenge** tab, students write this attack themselves in Python and recover a new secret message in every game. The lab counts the oracle queries that their program sends.

## When to Use It

- **Teaching the Vaudenay 2002 attack** — the demo walks through byte-by-byte recovery, full-block recovery, and multi-block decryption with live oracle query counts, making the O(256 × 16 × n) complexity tangible.
- **Auditing legacy CBC implementations** — understanding how a padding oracle arises (HTTP error codes, TLS alerts, timing differences) is essential before assessing whether a system is vulnerable.
- **Comparing CBC defenses** — Panel 6 runs the same attack against leaky CBC, uniform-response CBC, and Encrypt-then-MAC, then demonstrates AES-256-GCM tamper rejection.
- **Security training and CTF preparation** — the interactive byte-grid visualizer and speed controls make the attack mechanics concrete for hands-on learners.
- Do NOT use this as a production encryption library — it is a teaching demo; the oracle and key live in the same browser context; there is no network oracle, no real confidentiality boundary, and no key management.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-padding-oracle](https://systemslibrarian.github.io/crypto-lab-padding-oracle/)**

The demo has six tabbed panels and, as the last tab, a Python Challenge. Panels 2–4 let you encrypt bounded learner-provided plaintext with a random AES-128-CBC key, then run the padding oracle attack at adjustable speeds (slow/medium/fast) while watching byte-by-byte recovery on an interactive grid. The full-ciphertext panel caps input at 128 UTF-8 bytes so a browser exercise cannot turn into an unbounded WebCrypto workload. Panel 6 lets you encrypt with AES-256-GCM, tamper with the ciphertext, and see authenticated decryption reject without returning plaintext.

Four parts of the six panels are exercises rather than statements:

- **Panel 1 — craft the last padding byte.** Set up a ciphertext whose final block decrypts to a full padding block, choose what its last decrypted byte becomes (the page XORs the difference into `C[n−1][15]`, exactly as the attack does), and commit to *valid* or *invalid* before the real WebCrypto oracle answers. Your running score is kept.
- **Panel 3 — you pick the target block.** The plaintext to recover is typed by the learner, with a live byte count, instead of being fixed in the source.
- **Panel 6 — the same attack against three servers.** The identical `recoverBlock()` runs against a leaky server, a server that performs the same padding check but answers identically whatever it found, and an Encrypt-then-MAC server. The leaky one gives up its plaintext; against the other two the attack genuinely fails — it exhausts all 256 probes for a byte and stops. The table reports oracle queries, how many reached the padding check, and how many died at MAC verification, so "this defense works" is a counter rather than a caption.
- **Panels 3 and 4 — graded recovery.** Both compare the recovered bytes against the plaintext the session actually encrypted and print a byte-for-byte match badge (or a mismatch), rather than echoing the input back.

## Challenge: Write the Padding Oracle Attack in Python

The [Challenge tab](https://systemslibrarian.github.io/crypto-lab-padding-oracle/#challenge) lets
students write and run Python in the page. It is at intermediate level and has two exercises.

| Exercise | The server | What its answer means |
| --- | --- | --- |
| Read a message from a server that leaks padding validity | the lab's leaky CBC server | True: the decrypted block ends in valid padding |
| Run the same attack against Encrypt-then-MAC | the lab's server that checks a MAC (message authentication code) before it decrypts | False can also mean that the MAC check failed; the program from the first exercise should fail here |

Every game makes a new message of 18 to 30 characters, a new AES-128 key and a new IV, and encrypts
the message to two blocks. The program calls `oracle.info()`, which is free and allowed up to 8 times
per game, and receives the IV and the ciphertext. It then sends pairs with `oracle.query(pairs)`. A
pair is 32 bytes: the previous block, then the ciphertext block to decrypt. One call takes a list of
up to 256 pairs and returns a list of True or False. A game allows 10,000 pairs in at most 1,000
calls. The lab counts pairs, not calls, and shows the number with the result.

A game is won only when the returned bytes are exactly the secret message, without its padding.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval.
Predicted from the padding rule, not from running the code:

- The worked solution wins every game against the leaky server. It sends 8,195 pairs: 256 values for
  each of 32 bytes, one more question for the last byte of block 1 and two more for block 2.
- A program that takes the first valid value for the last byte, without a second question, wins half
  of the games. In the last block two values are valid: the one that makes the last byte `01`, and
  the one that leaves the real padding as it is. Which one comes first is a matter of chance.
- The starter wins no game, and neither does a control that never sets the known bytes to the next
  padding value.
- Against Encrypt-then-MAC the same solution wins no game. The server refuses every changed pair
  before it decrypts, so its answers do not depend on the message.

An exception, a wrong return type, too many pairs or a timeout stops the run as an error and is never
counted as a win. The result is about this lab's two small servers, not about any real server.

Both servers are the ones the panels use, in `src/oracle.ts`. The rules of the game are in
`src/challenge/padding-recovery.ts`. Python runs in the browser with Pyodide, which is served from
this site and loaded only on the first run.

**Python kit.** The panel links to `padding-oracle-python-kit.zip`, which plays the same games on
your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## Build & Verify

```bash
npm test          # Python kit (12 tests), attack engine and server modes (24), Challenge game (15)
npm run type-check
npm run build     # needs Python 3 for the kit's zip file
npm run test:a11y # Playwright: WCAG A/AA scan, the functional exhibit gates and the Challenge
npm run test:workflow
npm run test:mutations
npm run test:challenge-mutations # 75 deliberate mistakes in the rules of the Challenge
```

`e2e/attack.spec.ts` drives the shipped page: recovered plaintext and the byte-for-byte badges,
the oracle query counters, the AES-GCM rejection (and that the protected message never appears),
the learner padding predictions, and the defense bench — including the two servers the attack must
fail against.

`e2e/challenge.spec.ts` runs the Challenge with real Python in the browser: the starter, the solution
and the control, broken rules, endless loops, shared links, the Challenge tab, and the panel at three
screen sizes. The expected values in `python/fixtures/padding-recovery.json` come from OpenSSL and
from the published AES-128-CBC vectors in RFC 3602, section 4.

## What Can Go Wrong

- **Distinguishable error responses** — any reliably different response after padding validation can supply the one-bit oracle; this is what broke ASP.NET (MS10-070 / CVE-2010-3332). A particular HTTP status-code pair is not required.
- **Timing side-channels in padding validation** — even constant-time padding checks can leak information through MAC computation length differences, as demonstrated by Lucky Thirteen against TLS CBC cipher suites.
- **Ignored padding bytes in SSL 3.0** — SSL 3.0 only validates the last padding byte, so whether the server accepts a modified record is itself a padding oracle — which is what POODLE (Padding Oracle On Downgraded Legacy Encryption) exploits to recover one plaintext byte per ~256 requests.
- **Predictable IVs in TLS 1.0** — reusing the last ciphertext block as the next record's IV (BEAST) enables a related chosen-plaintext attack against CBC, even without a padding oracle.
- **Processing unauthenticated CBC** — verify integrity over the IV, ciphertext, and relevant context before attempting padded CBC decryption. Prefer a reviewed AEAD construction such as AES-GCM or ChaCha20-Poly1305 for new designs.

## Real-World Usage

- **TLS 1.0–1.2** — these versions supported CBC suites. The current TLS 1.3 specification, RFC 9846 (2026), obsoletes RFC 8446 and defines no CBC suites.
- **ASP.NET encrypted data** — MS10-070 documented padding-dependent error information that could disclose encrypted data such as ViewState and enable tampering. Microsoft's update added authentication to encrypted ASP.NET data.
- **IPsec ESP** — the Encapsulating Security Payload protocol supports AES-CBC mode for VPN tunnels; implementations must use Encrypt-then-MAC to avoid padding oracles.
- **OpenSSL / GnuTLS / NSS** — all three major TLS libraries required patches for Lucky Thirteen timing side-channels in their CBC padding validation paths.
- **CMS / S/MIME** — CMS adds its trailing padding only for content-encryption algorithms that require block-multiple input. S/MIME 4.0 supports both AES-GCM and AES-CBC and recommends AES-256-GCM when the recipient's capabilities and S/MIME version are unknown. Efail (2018) demonstrated plaintext exfiltration risks in S/MIME implementations, including risks enabled by CBC malleability.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-padding-oracle
cd crypto-lab-padding-oracle
npm ci
npm run dev
```

## Citations

- **Vaudenay, S. (2002).** Security Flaws Induced by CBC Padding — Applications to SSL, IPSEC, WTLS. *EUROCRYPT 2002, LNCS 2332, pp. 534-545.* [PDF](https://www.iacr.org/archive/eurocrypt2002/23320530/cbc02_e02d.pdf)
- **Al Fardan, N.J. & Paterson, K.G. (2013).** Lucky Thirteen: Breaking the TLS and DTLS Record Protocols. *IEEE S&P 2013.* [PDF](https://www.isg.rhul.ac.uk/tls/TLStiming.pdf)
- **Möller, B., Duong, T., & Kotowicz, K. (2014).** This POODLE Bites: Exploiting the SSL 3.0 Fallback. *Google Security Research.* [PDF](https://openssl-library.org/files/ssl-poodle.pdf)
- **Duong, T. & Rizzo, J. (2011).** Here Come The ⊕ Ninjas. *Ekoparty 2011.*
- **Microsoft (2010).** [MS10-070: Vulnerability in ASP.NET Could Allow Information Disclosure](https://learn.microsoft.com/en-us/security-updates/SecurityBulletins/2010/ms10-070).
- **Microsoft.** [Timing vulnerabilities with CBC-mode symmetric decryption using padding](https://learn.microsoft.com/en-us/dotnet/standard/security/vulnerabilities-cbc-mode).
- **Rescorla, E. (2026).** [TLS 1.3, RFC 9846](https://www.rfc-editor.org/info/rfc9846/) (obsoletes RFC 8446).

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Padding-oracle attack on CBC.** Serge Vaudenay. Security Flaws Induced by CBC Padding — Applications to SSL, IPSEC, WTLS... Advances in Cryptology (EUROCRYPT), LNCS 2332, 2002. [doi:10.1007/3-540-46035-7_35](https://doi.org/10.1007/3-540-46035-7_35). Shows that a receiver which reveals whether a chosen CBC ciphertext decrypts to valid padding allows an efficient side-channel attack, with applications to SSL/TLS, IPsec and WTLS; it is the attack of Panels 1 to 4 and of the Challenge.
- **Lucky Thirteen timing attack.** Nadhem J. AlFardan and Kenneth G. Paterson. Lucky Thirteen: Breaking the TLS and DTLS Record Protocols. IEEE Symposium on Security and Privacy, 2013. [doi:10.1109/sp.2013.42](https://doi.org/10.1109/sp.2013.42). Recovers plaintext from TLS and DTLS records, in OpenSSL and other implementations, through a delicate timing analysis of decryption processing: the timing padding oracle in Panel 5 and the reason for the limitation on Defense 2 in Panel 6.
- **Attacks on Lucky Thirteen countermeasures.** Eyal Ronen, Kenneth G. Paterson and Adi Shamir. Pseudo Constant Time Implementations of TLS Are Only Pseudo Secure. ACM Conference on Computer and Communications Security (CCS), 2018. [doi:10.1145/3243734.3243775](https://doi.org/10.1145/3243734.3243775). Uses cache-timing attacks to recover most of the plaintext from four patched TLS libraries whose Lucky Thirteen countermeasures were only pseudo constant time, the gap that Defense 2 in Panel 6 warns about.
- **Encrypt-then-MAC analysis.** Mihir Bellare and Chanathip Namprempre. Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm. Advances in Cryptology (ASIACRYPT), 2000. [doi:10.1007/3-540-44448-3_41](https://doi.org/10.1007/3-540-44448-3_41). Compares notions of authenticated encryption, ciphertext integrity among them, and analyzes the generic ways of combining an encryption scheme with a MAC, including Encrypt-then-MAC: the order used by the server that stops the attack in Panel 6 and in the second exercise of the Challenge.
- **AES specification.** National Institute of Standards and Technology (US). Advanced Encryption Standard (AES). FIPS 197, updated 2023. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). The defining block-cipher standard.
- **CBC mode specification.** Morris Dworkin. Recommendation for Block Cipher Modes of Operation: Methods and Techniques. NIST SP 800-38A, 2001. [doi:10.6028/nist.sp.800-38a](https://doi.org/10.6028/nist.sp.800-38a). The December 2001 mode-of-operation specification, including CBC.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [Timing Oracle](https://systemslibrarian.github.io/crypto-lab-timing-oracle/)
- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)
- [Shadow Vault](https://systemslibrarian.github.io/crypto-lab-shadow-vault/)

<!-- END GENERATED RELATED DEMOS -->

The page and these two lists share `src/reading.json` and `src/related.json`. Run `npm run reading:write` in the application directory after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
