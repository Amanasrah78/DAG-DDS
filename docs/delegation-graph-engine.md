# Delegation Graph Engine

## Scope

The graph engine evaluates authorization provenance independently of DDS transport and cryptographic verification. Its inputs are already authenticated, structurally valid grant records.

## Graph model

The engine accepts a finite acyclic AND-OR graph.

- A root grant creates one support containing its edge identifier.
- A sequential grant adds its edge identifier to every support inherited from its parent.
- An OR node unions the support families of its predecessors.
- An AND node forms unions from one support in every required predecessor family.
- Every result is reduced to an inclusion-minimal antichain.

## Authorization rule

For operation `omega`, authorization remains active after revoking edge set `R` exactly when at least one minimal support is disjoint from `R`.

## Required behavior

The implementation must:

1. reject duplicate node and edge identifiers;
2. reject missing predecessor references;
3. reject cyclic graphs;
4. preserve all inclusion-minimal alternative supports;
5. require every branch of an AND node;
6. remove redundant support supersets;
7. preserve an operation when an independent support remains active;
8. deny an operation when every support intersects the revoked set;
9. fail closed when configured graph, edge, or support limits are exceeded;
10. produce deterministic support ordering.

## Initial limits

The first implementation uses explicit bounded storage:

- 128 graph nodes;
- 128 grant edges;
- 32 edges per support;
- 16 predecessors per graph node;
- 128 minimal supports per operation;
- identifiers of at most 63 characters.

These are deployment limits, not complexity claims. Exceeding any limit returns an explicit error and produces no authorization result.

## Trust boundary

This module does not verify signatures, certificates, time intervals, semantic scope attenuation, manifests, or DDS permissions. Those checks remain separate and must complete before a grant is marked active.

## Initial test cases

- one valid sequential path;
- two alternative OR paths;
- one full AND join;
- removal of a redundant support superset;
- revocation of one alternative path;
- revocation of the final active support;
- missing AND branch;
- duplicate identifier;
- missing predecessor;
- cycle rejection;
- configured-limit failure.
