# JANUS program collection

[Play the collection](collection/index.html) · [Build records](collection/Components.csv) · [Download the rebuild kit](collection/JANUS-Rebuild.zip) · [SHA-256](collection/SHA256SUMS)

The public set contains 137 original Apache-2.0 programs and eight retained builds with individual notices. Earlier names and figures identify research subjects and historical slots. A replacement demonstrates the guest instructions and behaviour in its build record. It does not reproduce the former software or establish compatibility with the named console.

The [source edition](source-edition/index.html) checks traces, frames and input identities. The [state explorer](source-coverage/index.html) covers reachable states for the 137 originals. The [selected viewer](source-edition/Selected.html) checks 31 cases for the eight retained builds. Afterlight is a separate original study.

## Independent build

Compare the downloaded ZIP with SHA256SUMS before extraction. Read README.md inside for the open toolchain and pinned versions. From the extracted directory, use fresh output directories.

    python3 -IB rebuild.py --check
    python3 -IB rebuild.py ../tideglass --only D013
    python3 -IB rebuild.py ../all --fetch-zlib

D127 requires one external zlib source file. The last command retrieves the pinned crc32.c and verifies its digest. The README also documents how to supply it offline. The source kit includes program and compiler notices. A hash match establishes identity, not a licence grant.

The [historical record](https://github.com/NellInc/Janus/blob/7d162895316cebfa3bb264a9bb81f87f1398fd8b/docs/PROVENANCE.md) describes the earlier research gallery.
