# AES Encryption in Verilog

Implementation of the AES-128 encryption algorithm (FIPS-197).

## Algorithm Overview
10 rounds of: SubBytes → ShiftRows → MixColumns → AddRoundKey
(the final round skips MixColumns), with a key expansion unit producing the round keys.

## Modules
| File | Purpose |
|---|---|
| sbox.v / sub_bytes.v | Byte substitution |
| shift_rows.v | Row rotation |
| mix_columns.v | Column mixing over GF(2^8) |
| add_round_key.v | XOR with round key |
| key_expansion.v | Round key generation |
| aes_top.v | Top-level control/datapath |

## Verification
Tested with the FIPS-197 Appendix C.1 test vector:
- Key:        `000102030405060708090a0b0c0d0e0f`
- Plaintext:  `00112233445566778899aabbccddeeff`
- Ciphertext: `69c4e0d86a7b0430d8cdb78070b4c55a`


## Tools
Verilog, Xilinx Vivado [version]