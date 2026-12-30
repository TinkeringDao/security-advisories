# TinkeringDao Labs — Public Disclosure Commitment Ledger

This ledger records anonymized `SHA-3-512` cryptographic commitments of canonical advisory preimages (`canonical-json-v1`) on the date of private vendor disclosure.

Vendor names, product identifiers, and technical details are omitted until coordinated publication. Once disclosed, each advisory preimage in `advisories/` can be independently verified against its Day-0 hash with:

```bash
python3 tools/td_cvd.py verify advisories/<TD-ADV-YYYY-NNN>.preimage.json --ledger-dir .
```

| Advisory ID | Commitment Date (UTC) | SHA-3-512 Commitment | Status | Published Advisory |
| --- | --- | --- | --- | --- |
| `TD-ADV-2026-001` | `2026-12-08` | `eb5377b7f73442ee8f24bedc5d405b94a1ad69d05880565f906d5e5c1491c03987def82bb7c1a4d528dbe1cd746ee391e2e3e3302645ef0ac51d30855e718f7c` | Disclosed Privately | — |
| `TD-ADV-2026-002` | `2026-12-08` | `b4e38de45d9c677a988767802ac5cbaf166bc429a3c35b11c395681d3e38aba546aa20bc6fe1437b01a44079a9e7a14c4581b127c1de39c891b9e5ecdcf7a4e0` | Disclosed Privately | — |
| `TD-ADV-2026-003` | `2026-12-08` | `75a8560c950562f6a91f5a9235d2c2e20247dc8d95ef5fff58e33e1c115f358edc7a1b716fbd08b80f8f50a06114a2d4e589e8871f5382b0a46a2587b5b4cb7e` | Disclosed Privately | — |
| `TD-ADV-2026-004` | `2026-12-08` | `00149cbab735563919d52b4c392b602378a1ddc10c6e634e8c65bd07d31f8ac8b58e6c2e41d7818ca144a0930b9917cce7c03c8f3afe6d53d7cfaedfe9f67fb7` | Disclosed Privately | — |
| `TD-ADV-2026-005` | `2026-12-08` | `4325b8751dfc334139ef510cef33241d840fa99585f0547c5b07cb54b014365891889737a150c75322989956f000a0f614652ede3a7d5bef3ecbecbe130a50f3` | Disclosed Privately | — |
| `TD-ADV-2026-006` | `2026-12-10` | `de8bc3c4bc07e30eb59b90fa15172e1d452456267bcc9bd3aebde176844ba975819f91080c37506554717cd5d40a5dd89dc5e40f4ab8763ac6cc76845169b73e` | Published | [`advisories/TD-ADV-2026-006.md`](advisories/TD-ADV-2026-006.md) |
| `TD-ADV-2026-007` | `2026-12-15` | `a73360ec5737f86671e7918bb684b7ed47b913627b45aebf6235889f02587b34a3ffd9996db80ae203bf5e1be87abd8700e810029b584d653670fa85d3daef8a` | Disclosed Privately | — |
| `TD-ADV-2026-008` | `2026-12-15` | `6b506378330d05379a81fb4f5fd07cb44bdd9ec3460c8ab18336075cff2b673cc3f2503781d98dc6c4b9d4c07458672323f298b86b8cf3ccd5f50060747a9418` | Disclosed Privately | — |
| `TD-ADV-2026-009` | `2026-12-15` | `f9b7bb6256602dfdbcdef5f332aaccfdc4383ada61d5fc37fbc2fbd7cb5f6d12f84bf4f531ae68d7bd9841fd78b737195ed81d7e83be06395663adfa99c7fcee` | Disclosed Privately | — |
| `TD-ADV-2026-010` | `2026-12-15` | `40cf62c7679b2a8f908dd511cc12e994eaed215a6962ef683a4e306345295306bc45bc2104de8c9ee87faefdc7da280c2de5bbd8da1ba6291877f3081201a0ab` | Disclosed Privately | — |
| `TD-ADV-2026-011` | `2026-12-15` | `bb1c47099d487d8f510ec82e12c9a7a63ed95d62850d8d8dd602ad4a90aee3d702229ab5b4875f524088501e390d71bbccc701a539b4fcc6561f3852dcc64863` | Disclosed Privately | — |
| `TD-ADV-2026-012` | `2026-12-17` | `387c027cc9962811c1f17e5fed2d392a4d52cac156af11eee0696d4154c681b032d384ed9b266205dac5f3d6df3f151304dfe782648086d8558ed4a39c2dfae7` | Disclosed Privately | — |
| `TD-ADV-2026-013` | `2026-12-17` | `b13960b3ee5b23cd7d956b140970590f6dcc54dc531cb98eb976fda56259bb65ab87110a3d2c7a781dd5420f8acc13003d64f0bc817ee72d3b0e0c68c725b6e5` | Disclosed Privately | — |
| `TD-ADV-2026-014` | `2026-12-17` | `4aae75a4bf26114d82efdd7f8ae8ba617745c1175b4aef91a8a10fe9842943e11331b39e0fb8ff46d53fa976ef38a0f6c44a4be7825e1d98e07df13427fb0840` | Disclosed Privately | — |
| `TD-ADV-2026-015` | `2026-12-17` | `ba0c9b901f2df47244ab4f5c52ad212536b059544cf0d0f1d0ba16730e0222bdf2f07147a16ac7ec8dad560e69cdf0b60e6fb3bfe2ea6fcb3581dea5020dd261` | Disclosed Privately | — |
| `TD-ADV-2026-016` | `2026-12-19` | `398f15f9a40344ae4377492e1f7c48a6db65a79ff2f263674962feaa37241a4df009c0c1cff62b0aa4fc002fecd6bf1d2652f063b7f2d56a263f965b3fb56f3f` | Disclosed Privately | — |
| `TD-ADV-2026-017` | `2026-12-19` | `9ccdbc232c1963ce8a238970679e93c39219634c6fb2981d6e8030a3fb116e8217124ef96a41d59156dcbb7a7cd7dd1926e6b20e757ed1c45a386d688b678d88` | Disclosed Privately | — |
| `TD-ADV-2026-018` | `2026-12-19` | `aa46660c08f544d861cd5f16ee5f884774c023308e6d608e4a0558c149fe572d2175b81962740e65b26356405c57c7b4b7c7d8526130c7a7d51e6852c2310e09` | Disclosed Privately | — |
| `TD-ADV-2026-019` | `2026-12-19` | `35ca9bff96ca73a046ebe5d3c02591ee6e1ee6d13504d0e3cbdc61485777de6d23631c8644f7961c8e05bd6c0da8aa11f5789dacbe853fcdf0990d72b80105d5` | Disclosed Privately | — |
| `TD-ADV-2026-020` | `2026-12-19` | `c2e74422c8f1aee02863508e49838930e9b015d53cc4c741e7e4ce4dbdedcead3053d29da8d64efd7327d76daddf358d926782c70a013129e6fcc7660a4827d0` | Disclosed Privately | — |
| `TD-ADV-2026-021` | `2026-12-20` | `b1573b132792bbe980c522c83fb9a2a3c8e702a7a53c5f179299b76de39cb0fa2e26e6cb05fd3673bd2de89e132564a2c94cfd7c97d30e17f2c51e7da951674d` | Disclosed Privately | — |
| `TD-ADV-2026-022` | `2026-12-20` | `06650847cb32cbddbfc4ed602f5de962864c26cb64a13409e4a9d0f223b7133c450876b0b4dc88fa5af0df93ca10cdd795388ac5477a36701cab3e7673aa24cb` | Disclosed Privately | — |
| `TD-ADV-2026-023` | `2026-12-20` | `6cf3072c5d2082888d2000c022d5180152bdc0dbf6826e8357f00dc5523ad56c39c336d79c6284c0b14ca684894eb31e244761e52aee208c8b41a495fac59b31` | Disclosed Privately | — |
| `TD-ADV-2026-024` | `2026-12-21` | `6d1e49211da14b2213747692e22c5bbd5beda9b6746bad01dee42aaae8031f16568d74f161bd23f7d8ee2e06de8e7a0122c36817442b283112cf012e59af98a2` | Disclosed Privately | — |
| `TD-ADV-2026-025` | `2026-12-21` | `eefd80665da065f2c331875a83392e8b125d9a44332971fafcfeef0352230b2bb27099e84377814350eeda207b1917fb42b2a6f3d3b6e90a0af4312895e586f9` | Disclosed Privately | — |
| `TD-ADV-2026-026` | `2026-12-21` | `fc732598bca108ca8d69eb42ce86ac771d87f4155b278a1efcf46fec99d2523771148c972fc21dc310bdd1a8c896a090e598119368606df5bab4079fc1f5f316` | Disclosed Privately | — |
| `TD-ADV-2026-027` | `2026-12-21` | `abd6e2f2e8c10f972486f911ce66c2407ac343c912297ae2554c38f78bdc21d35cc6d8fb224d771be840214bd78bb98d1da1cf54a551fbecc9bf268fbcd0f7d1` | Disclosed Privately | — |
| `TD-ADV-2026-028` | `2026-12-26` | `a500c2d03a1be892311fc5c360f89672d1845878050cd9274be8722a04f80c42e7594e23039db1cfebade66f59344e13f87e8dc37bd253fa77aca7d68d388f62` | Disclosed Privately | — |
| `TD-ADV-2026-029` | `2026-12-26` | `3f890fa0a71a5608e20d48378f13dff712d938151a98b615b2cec855af84724cfaebb8eaa207ac4f9218800c94ff1ad4c664410152d5de357bb0d9e0588f1611` | Disclosed Privately | — |
| `TD-ADV-2026-030` | `2026-12-26` | `1068ae90aca7346946002eb61e27c72c305924e7e6cecce06d0ea1e584acce48fe66c08f1e24cca7b7395b3535e9c9d3bcf1c5772327e6b6c0b943eab1d5ac98` | Disclosed Privately | — |
| `TD-ADV-2026-031` | `2026-12-26` | `9f5bd4e8b744c2e69fe880f55332b86ad63881334925f9b7715f9651f4b2c9615e464bc5e363cb058c617255aad0f586c2ab1c76761d3036a9dfa0dbe584cf18` | Disclosed Privately | — |
| `TD-ADV-2026-032` | `2026-12-26` | `8f543af91e490bad81e25ce33b8c88dbbcd01e13e9354e110162210399494feb4069c7f259f8bc7501b123c45dfa1cc5be07fdf4944af6a78e37cb5e0f2af0d5` | Disclosed Privately | — |
| `TD-ADV-2026-033` | `2026-12-26` | `caf5f1e8452150c419b4262aa323a24694910f9bdb3451786839a20c150f046e070b38c7f3cbeb4713cd8ea71730e050031fa2f88814b73bc23ae362d0b63018` | Disclosed Privately | — |
| `TD-ADV-2026-034` | `2026-12-26` | `f08e4965dcbfb60d48c52889b9ac0837c4d1f6192ca7e1b05e3b822f446a8925cc26a0c33ad120757a62c3307a00d2f2bd761ab9150879fd8c4d843b321861ca` | Disclosed Privately | — |
| `TD-ADV-2026-035` | `2026-12-27` | `a2e6e4c96f421bf0b04351ca63b7c7a2c33cb0815d982bb3a41d3a17c77c2e089873a0f36089c9970340f6e555532ef93b582233a7256d2894e5655853119eae` | Disclosed Privately | — |
| `TD-ADV-2026-036` | `2026-12-30` | `b71932f86b2f6e410dcbdafa4c4a54968478f7270acade72f9e19fe39b72db296f36b86c8fca1ed5bf2264b02ba980a8eaa9be82afc8b527ca76628fe0fdb1f0` | Disclosed Privately | — |
