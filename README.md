# talos-policy-language

The SELinux policy for Talos Linux, written as a Rust program that generates it in [CIL](https://github.com/SELinuxProject/selinux-notebook/blob/main/src/cil_overview.md).

```shell
# Generate policy.cil with a default configuration.
cargo run -- generate

# Generate from a manifest, and compile it with secilc (which must be on the PATH).
cargo run -- generate --config manifest.yaml --compile
```

A manifest selects the optional parts of the policy:

```yaml
extensions:
  - tailscaled
  - iscsid
policyFeatures:
  - pod-nvidia-gpu-access
```

## Principles

These are the rules the codebase tries to keep.

1. **The program is a pure function.**
   One binary and one config produce one output policy.
   There are no other inputs: no environment, no network, etc.
2. **If it compiles, the policy it generates is valid.**
   Domains, classes, permissions, roles and users are Rust enums, so a typo is a compile error, not a policy that fails to load.
   Keeping items as enums also allows the compiler to enforce exhaustive matching over such sets, which additionally helps to ensure correctness.
   Where the type system cannot rule something out, a constructor panics as the policy is generated, so `generate` fails instead of writing a broken policy.
   This cannot be guaranteed in every case, but it is the goal regardless.
   Incorrect configurations should be unrepresentable.
3. **The codebase grows along a fixed set of dimensions.**
   Most change over time should be additions along a few known axes: a new `Domain` variant, a new entity with corresponding `EntityPolicy`, a new rule in an existing bucket, etc.
   Each addition should look like its neighbors, and touch little outside its own dimension (see [Adding an extension service](#adding-an-extension-service)).
   The core (`src/cil.rs`, `src/object.rs`, the `EntityPolicy` buckets, permissions, RBAC) should rarely change.
   When a change does not fit an existing dimension, treat that as a design question: either rework it to fit, or deliberately add a new dimension, rather than adding a one-off special case.
   This way the codebase gets bigger over time without getting proportionally harder to understand, and its entropy grows at a sustainable rate.

## Map of the codebase

| Path | What it holds |
| --- | --- |
| `src/main.rs`, `src/cli.rs` | The command line: `generate` writes the CIL, and optionally compiles it with `secilc`. |
| `src/config.rs` | The YAML manifest configuring the policy statically. This is separate from any runtime booleans configured in a policy. |
| `src/policy.rs` | `SELinuxPolicy`, which assembles every part below into the full policy document. |
| `src/cil.rs` | `CILStatement`, the only place that knows CIL syntax, and the `CompileCILRules` trait everything lowers through. |
| `src/object.rs` | `PolicyObject`: each named thing in the policy is an enum variant, whose `definition()` declares it. |
| `src/classes/permissions/` | Boilerplate: every object class the kernel advertises, and its permissions. |
| `src/classes/mod.rs` | The `classes!` table tying each `ObjectClass` to its permission set. |
| `src/classes/composites.rs` | Composite permissions: named sets of permissions spanning classes, like CIL classmaps. |
| `src/domains/domain.rs` | Every domain (SELinux type) in the policy, and its definition: what its processes are granted, and the paths labelled with it. |
| `src/domains/composites.rs` | Composite domains (CIL type attributes): named, flat sets of domains. |
| `src/rbac/` | Roles and users. |
| `src/entities/` | Entities: the rules the policy allows, bundled by what on the system they are for. |
| `src/booleans.rs`, `src/mls.rs`, `src/mcs.rs`, `src/sids.rs`, `src/filesystems.rs`, `src/policycaps.rs` | Booleans, MLS levels, MCS categories, initial SIDs, filesystem labelling and policy capabilities. |
| `src/tests/` | Testing infrastructure. |

### Permissions

`src/classes/permissions/` is a direct translation of the classes and permissions the kernel advertises (`security/selinux/include/classmap.h`).
It should hardly ever change: only when the kernel adds a class or a permission.

### RBAC

`src/rbac/` instantiates the roles and users.
Unless something changes in how Talos is administered, it should stay fairly static.

### Domains

In this codebase, a **domain** is an SELinux type: the two are one and the same.
SELinux usually reserves "domain" for the types processes run in, and calls the rest (files, devices, sockets) types.
Here every type is a `Domain`, whether a process runs in it or not.

`src/domains/domain.rs` enumerates the entire set of domains in the policy.
If a type is not a variant of `Domain`, it is not in the policy.

Composite domains in `src/domains/composites.rs` are intentionally not recursively definable.
Each lists every domain it holds, rather than building on other composites.
The generated policy is flat, and nested attributes would make it harder to tell which domains a rule covers when reading it.

### Entities

The policy groups common behavior on the system into an **entity**, which bundles the rules the policy allows for it.
An entity is typically a single process, but can be a class of processes, such as pods or the containers of an extension.

| Path | Entities |
| --- | --- |
| `src/entities/system/` | The services that ship with Talos: machined, udevd, the containerds, kubelet, and so on. |
| `src/entities/composites/` | Rules shared by every domain of a composite domain, such as every process (`any_p`) or every pod (`pod_p`). |
| `src/entities/extension/` | Services shipped by system extensions, included when the manifest selects them. |
| `src/entities/policy_features/` | Opt-in access beyond the base policy, such as Kubernetes pods' access to devices, each behind a boolean, included when the manifest selects them. |
| `src/entities/debug/` | Permissive access for testing on development builds. |
| `src/entities/policy/` | `EntityPolicy`, the fixed buckets every entity sorts its rules into: exec, processes, privileges, files, create, relabel, devices, filesystem, ipc, network and kernel. |
| `src/entities/conditional.rs` | `Conditional`, an `EntityPolicy` in force only while a boolean is on (or off). |
| `src/entities/statement.rs` | `EntityStatement`, the subset of CIL the buckets lower to. |

Each entity declares its policy as an `EntityPolicy`, filling only the buckets it needs.
Each bucket holds rules of its own type, and a rule whose permissions belong in another bucket panics as it is built, so a reader can find everything an entity does to, say, files in one place.

Policy that depends on a boolean is declared separately, as the entity's `conditionals`.
Each `Conditional` holds an `EntityPolicy` of its own, which cannot hold another conditional: CIL does not let them nest.

### Adding an extension service

When adding an extension, you will typically want a new entity, and perhaps a new domain:

1. If the service needs a domain of its own, add a variant to `Domain` in `src/domains/domain.rs`, with its CIL name and its definition.
   Add it to the composites it belongs in (`container_p`, `system_container_p`, `extension_p`) in `src/domains/composites.rs`.
2. Add a variant to `ExtensionEntity` in `src/entities/extension/mod.rs`, and a module of its own holding the entity.
   Map the variant to the entity in `ExtensionEntity::definition`.
3. The variant's kebab-case name is what a manifest selects it by, such as `qemu-guest-agent`.
