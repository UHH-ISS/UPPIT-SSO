# UPPIT: Unlinkable Single Sign-On with Pairwise Pseudonyms and Threshold Support

This repository contains an implementation of the UPPIT protocol including reference implementations for the **Identity Provider (IdP)**, **Relying Party (RP)**, and **user**.
We provide the evaluation benchmarks of Section 4 of the paper.

We provide Docker builds and a `docker-compose` setup to easily deploy the **IdP**, **RP**, and **user example**.

To start all services, use the following command:
```
docker compose up
```

Once running, access the REST APIs at:
- **IdP API:** [http://localhost:8080/swagger-ui/](http://localhost:8080/swagger-ui/)
- **RP API:** [http://localhost:8081/swagger-ui/](http://localhost:8081/swagger-ui/)

---

## Repository Structure

```text
UPPIT/
├── crypto-lib/                      # Implementation of cryptographic operations of UPPIT and the Criterion benchmarks
│   └── benches/                     # Benchmarks for UPPIT
├── identity-provider/               # Reference implementation of an IdP exposing a REST API for RPs and users
│   └── Dockerfile                   # Dockerfile to build and run the IdP (does not include the database)
├── relying-party/                   # Reference implementation of an RP exposing a REST API for the user
│   └── Dockerfile                   # Dockerfile to build and run the RP (does not include the database)
├── user/                            # TypeScript user implementation with cryptographic operations and REST API calls
│   └── Dockerfile                   # Dockerfile to build and run the user example
├── docker-compose.yml               # Docker Compose configuration for the IdP, RP, user example, and database
├── OPPID-artifacts/                 # Modified copy of the OPPID artifacts used for related work benchmarking
│   └── benchmark_results_ccs26.log  # Results of our benchmark runs on our test hardware
├── related-work/                    # Imported implementations with custom Single Sign-On benchmarks
│   ├── el-passo/
│   │   └── bench/                   # Custom benchmark adapter for isolated Single Sign-On timings
│   ├── bison/
│   │   └── bench/                   # Custom benchmark adapters for isolated Single Sign-On timings
│   ├── unlimitid/
│   │   └── bench/                   # Custom benchmark adapter for isolated Single Sign-On timings
│   ├── spresso/
│   │   └── bench/                   # Custom benchmark adapter for isolated Single Sign-On timings
│   ├── ibm-idemix/
│   │   └── bench/                   # Custom benchmark runner for isolated Single Sign-On timings
│   └── uprove/
│       └── bench/                   # Custom benchmark adapter for isolated Single Sign-On timings
├── proves/
│   ├── easycrypt/                   # EasyCrypt games and reductions
│   ├── tamarin/                     # Tamarin protocol models
│   └── check-easycrypt-tamarin.sh   # Runs the selected EasyCrypt and Tamarin checks
├── UPSTREAMS.md                     # Source revisions and archive digest
├── Dockerfile.bench                 # Container build for the Criterion benchmarks
├── run_benchmarks.sh                # UPPIT Criterion benchmarks, native
├── run_benchmarks_docker.sh         # UPPIT Criterion benchmarks, Docker
├── run_sso_benchmarks.sh            # Cross-system SSO comparison, native
├── run_sso_benchmarks_docker.sh     # Cross-system SSO comparison, Docker
├── parse_results.py                 # Criterion JSON to the UPPIT evaluation tables
├── oppid_log_to_csv.py              # OPPID benchmark log to role-level CSV
├── build_normalized_sso_table.py    # UPPIT and OPPID comparison table
├── scripts/                         # SSO aggregation and run metadata
│   ├── aggregate_results.py         # SSO comparison in CSV, JSON, and LaTeX
│   └── write_manifest.py            # Benchmark invocation and metadata
├── results/                         # Published SSO inputs, exports, and checksums
│   ├── publication-input.tar.zst    # Raw inputs for the published SSO comparison
│   ├── publication-export/
│   │   ├── normalized_sso_table.tex
│   │   ├── sso_roles.csv
│   │   ├── sso_summary.json
│   │   └── SHA256SUMS
│   └── SHA256SUMS                  # Checksums for the input archive and export
├── benchmark_results.csv           # Detailed Criterion results
├── benchmark_results_table.csv     # UPPIT evaluation table in CSV
├── benchmark_results_table.tex     # UPPIT evaluation table in LaTeX
├── oppid_benchmark_roles.csv       # OPPID role-level results
├── normalized_sso_table.tex        # UPPIT and OPPID comparison
├── results.json.tar.zst            # Raw Criterion results
└── criterion_reports.tar.zst       # Criterion HTML reports
```

---

## Formal verification: EasyCrypt and Tamarin

- EasyCrypt proves that the modeled masked view reveals no information
  about the unlinkability challenge bit.
- EasyCrypt verifies the DDH game-reduction steps for the one-shot
  partial-unobservability games and bounded JOIN/RInit/RRem bookkeeping.
- In a common-snapshot model with an aggregate registration guard,
  EasyCrypt reduces modeled threshold-soundness violations to a token absent
  from the modeled signing history.
- For SESSIONBIND, EasyCrypt connects modeled violations to signature
  forgery, while Tamarin verifies request-to-issuance correspondence and at
  most one accepted response per session instance.

Run the selected EasyCrypt and Tamarin checks with:

```sh
./proves/check-easycrypt-tamarin.sh
```

---

## Evaluation

### Prerequisites

Clone the repository together with all related-work submodules:

```sh
git clone --recurse-submodules https://github.com/UHH-ISS/UPPIT-SSO.git
cd UPPIT-SSO
```

If you already have a clone without the submodules, run `git submodule update --init --recursive` from the repository root.

- **Rust** 1.91 or later and `cargo-criterion` for native UPPIT benchmarks.
- **Go** 1.23 or later for OPPID and its baselines. IBM Idemix requires Go 1.26.3 or later. [OPPID benchmarks](OPPID-artifacts/README.md) · [Idemix runner](related-work/ibm-idemix/bench/run_benchmarks.sh)
- **Node.js** 18 or later for the UPPIT user example and 20 or later for BISON and SPRESSO. SPRESSO also uses `npm` to install its dependencies. [SPRESSO runner](related-work/spresso/bench/run_benchmarks.sh)
- **Docker** is optional for containerized benchmark runs.
- **Python 3** for processing results from both native and container runs.
- **C++17 compiler** for native EL PASSO runs. [EL PASSO benchmarks](related-work/el-passo/bench/run_benchmarks.sh)
- **JDK 11 or 17** is recommended for native BISON runs. [BISON benchmarks](related-work/bison/bench/run_benchmarks.sh)
- **Python 2.7**, petlib, OpenSSL 1.1.1, and libffi for native UnlimitID runs. The Dockerfile lists the pinned Python dependencies. [UnlimitID benchmarks](related-work/unlimitid/bench/Dockerfile)
- **.NET 6 SDK** for native U-Prove runs. Put `dotnet` on `PATH` or set `DOTNET_BIN` to the SDK executable. [U-Prove runner](related-work/uprove/bench/run_benchmarks.sh)
- **`zstd`**, **`tar`**, and **`shasum`** or **`sha256sum`** to unpack and verify the publication data.

### UPPIT Criterion benchmarks

Both runners take the raw JSON output path as an argument.

```sh
cargo install cargo-criterion
./run_benchmarks.sh benchmark_results.json
```

To use the Docker build, run the container runner with its own output path.

```sh
./run_benchmarks_docker.sh results/criterion-docker/benchmark_results.json
```

After either run, open `target/criterion/reports/index.html` in the UPPIT directory to view the Criterion report. The plots can take a while to load.

### Related-work SSO comparison

The benchmarks and adapters under `related-work/` were written for this evaluation. They exercise the imported implementations and measure local Single Sign-On computation in isolation for the User, IdP, and RP. Registration, issuance, networking, TLS, REST, database access, and browser UI are outside the timed regions. Roles without applicable local protocol work are reported as `n/a`.

The runners accept `uppit`, `oppid`, `el-passo`, `bison`, `unlimitid`, `spresso`, `ibm-idemix`, and `uprove`. `all` selects every system. Related-work adapters default to 100,000 individually timed iterations per measured role. UPPIT and OPPID use their existing Criterion and Go benchmark. Use a new or empty output directory for each run.

```sh
./run_sso_benchmarks.sh --systems=all --output=results/native

./run_sso_benchmarks.sh --systems=el-passo --iterations=10 --warmup=2 \
  --output=results/el-passo-smoke

./run_sso_benchmarks_docker.sh --systems=el-passo --iterations=10 --warmup=2 \
  --output=results/el-passo-docker-smoke
```

Each custom benchmark has native and Docker runners in its `bench/` directory. These accept `ITERATIONS`, `WARMUP`, and `OUTPUT_DIR`. The IBM Idemix runners invoke the Go benchmark in `bccsp/`. [IBM Idemix benchmark](related-work/ibm-idemix/bccsp/sso_benchmark_test.go) · [Imported source revisions](UPSTREAMS.md)

A successful run keeps the raw files and writes the following outputs.

| Output | Contents |
| --- | --- |
| `manifest.json` | Invocation, source revision, host, and toolchain metadata |
| `sso_roles.csv` | Mean, sample standard deviation, median, and sample count per role |
| `sso_summary.json` | Validated results, NDJSON input hashes, and the input path relative to the output directory |
| `normalized_sso_table.tex` | Role-level means and ratios to UPPIT when a UPPIT result is included |
| `SHA256SUMS` | Checksums of the run files |

Each NDJSON system must provide a complete sample series or an explicit `n/a` entry for each role. SPRESSO's login-dialog, forwarder, and RP component samples are retained in the raw files. The comparison uses the aggregate login samples.

### Reproducing the published results

[The publication archive](results/publication-input.tar.zst) contains the Criterion JSON, OPPID role CSV, and Related Work NDJSON used for the [SSO comparison](results/publication-export/). The commands below extract the inputs, rebuild the UPPIT evaluation tables and OPPID role totals, and use them in the comparisons. With GNU coreutils, verify the checksums with `sha256sum -c SHA256SUMS` from `results/`.

```sh
(cd results && shasum -a 256 -c SHA256SUMS)

reproduction_dir=$(mktemp -d)
zstd -dc results/publication-input.tar.zst | tar -xf - -C "$reproduction_dir"
input_dir="$reproduction_dir/publication-input"
criterion_json="$input_dir/uppit/benchmark_results.json"
oppid_csv="$reproduction_dir/oppid_benchmark_roles.csv"

python3 parse_results.py "$criterion_json" \
  "$reproduction_dir/benchmark_results.csv" "$reproduction_dir/benchmark_results_table.csv" \
  "$reproduction_dir/benchmark_results_table.tex"
python3 oppid_log_to_csv.py OPPID-artifacts/benchmark_results_ccs26.log --output "$oppid_csv"
python3 build_normalized_sso_table.py --own "$reproduction_dir/benchmark_results_table.csv" \
  --oppid "$oppid_csv" --tex "$reproduction_dir/normalized_sso_table.tex"
python3 scripts/aggregate_results.py --input "$input_dir" \
  --uppit-criterion "$criterion_json" --oppid-roles "$oppid_csv" \
  --output "$reproduction_dir/sso-comparison"
```

### Flame graphs

To generate flame graphs, install Flamegraph.

```sh
cargo install flamegraph
```

For example, profile the login benchmark.

```sh
cd crypto-lib
cargo flamegraph --dev --bench login
```

----

## Manual Build
**Note:** Manual building is optional. You can also use the provided `docker-compose` setup.

### Identity Provider (IdP)
To build the identity provider, run:
```
cd identity-provider
cargo build --release
chmod +x target/release/uppit-idp
```

### Relying Party (RP) / Service
To build the relying party, run:
```
cd relying-party
cargo build --release
chmod +x target/release/uppit-example-rp
```

### User
To build the user, run:
```
cd user
npm install
npm run build
```

You can also run each step individually via the provided CLI:

```sh
cd user
npm run run -- create-identity
npm run run -- register "YOUR_USERNAME"
npm run run -- accounts
npm run run -- login "YOUR_USERNAME"
```

## Manual Start
After building the components, start them in the following order: **Identity Provider**, **Relying Party**, then **User**.

### Identity Provider
The identity provider requires a database, which is provided via `docker-compose.yml`:

```
cd identity-provider
./target/release/uppit-idp
```


Access the API at: [http://localhost:8080/swagger-ui/](http://localhost:8080/swagger-ui/)

### Relying Party / Service
The relying party requires both the identity provider and a database (provided via `docker-compose.yml`):

```
cd relying-party
./target/release/uppit-example-rp
```

Access the API at: http://localhost:8081/swagger-ui/

### User
The user depends on a running identity provider and relying party:
```
cd user
npm run run
```

**Acknowledgment:**
Generative AI assisted in the creation of non-critical code components in this project, mainly scripts and finding bugs.
The authors thoroughly reviewed, validated, and, where necessary, corrected all AI generated code prior to integration.
The authors exclusively developed the conceptual design, API and implementation of all core components, in particular the cryptographic primitives, protocols, and security relevant mechanisms.
We used AI to develop the EasyCrypt and Tamarin verification artifacts, guided by our formal model and the handwritten proofs in the paper.
