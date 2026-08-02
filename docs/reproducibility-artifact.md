# Consolidated Paper Artifact

The immutable release `dagdds-paper-v1.1` is the authoritative artifact for
the DAG-DDS manuscript. The release tag identifies the exact source revision
used by the complete evaluation. The release assets collect the measurements
that are intentionally excluded from the Git repository.

## Artifact contents

The consolidated archive contains:

- a source snapshot of the tagged revision;
- the manuscript source and publication figures;
- the original sequential DDS, permit, graph, resource, and revocation data;
- the graph-scaling, revocation-selectivity, and availability data;
- the concurrent DDS and permit-verification measurements;
- the open-loop saturation measurements;
- raw observations, summarized CSV files, host metadata, protocols, and logs;
- a top-level `SHA256SUMS` file covering every retained artifact file.

The tagged source contains all evaluation and plotting programs. The principal
entry points are:

- `scripts/run-evaluation.sh` and `scripts/summarize-evaluation.rb`;
- `scripts/run-concurrency-evaluation.sh` and
  `scripts/summarize-concurrency.rb`;
- `scripts/run-permit-concurrency-evaluation.sh` and
  `scripts/summarize-permit-concurrency.rb`;
- `scripts/run-saturation-evaluation.sh`,
  `scripts/summarize-saturation.rb`, and `scripts/plot-saturation.rb`.

The individual protocols and claim boundaries are documented in
`docs/evaluation-protocol.md`, `docs/graph-results-extension.md`,
`docs/concurrent-load-evaluation.md`, and `docs/saturation-evaluation.md`.

## Verification

Download both the consolidated archive and its checksum file from the GitHub
release, then run:

```sh
shasum -a 256 -c dagdds-paper-artifact-v1.1.tar.gz.sha256
tar -xzf dagdds-paper-artifact-v1.1.tar.gz
cd dagdds-paper-artifact-v1.1
shasum -a 256 -c SHA256SUMS
```

No private key, credential, packet capture, or unsanitized secret is included.
The archive is intended to support verification and reproduction of the
reported measurements, not to provide production credentials.
