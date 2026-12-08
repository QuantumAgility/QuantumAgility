# Release evidence signing

Manual CI dispatch on main may sign the security evidence manifest only after the test job succeeds. The signing job uses GitHub OIDC and Cosign; no local VEX private key is transferred. Sigstore keyless signing can publish workflow identity and signature metadata to public transparency services.

The signed manifest binds scan reports and image config identifiers, not distributable image archives or wheels. It is not a final release signature. Final publication requires separately verified immutable release artifacts, fresh image-scoped VEX where necessary, and a manifest covering the actual distributed bytes.

Normal CI does not apply old VEX documents to fresh images. A failing vulnerability gate prevents signing. Verify the bundle with the expected repository/workflow identity and GitHub OIDC issuer, then verify every manifest digest.
