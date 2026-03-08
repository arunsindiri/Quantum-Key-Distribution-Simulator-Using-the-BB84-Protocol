# BB84 Bob (Qiskit + TCP)

This application runs Bob's side of a BB84 Quantum Key Distribution simulation on Windows.
It listens on TCP port `5000`, exchanges BB84 data with Alice over JSON messages, estimates error rate (QBER), and decrypts Alice's encrypted message with XOR.

## Requirements

- Python 3.9+
- qiskit
- qiskit-aer

Install dependencies:

```powershell
pip install qiskit qiskit-aer
```

Run Bob:

```powershell
python bob_bb84.py
```

If port `5000` is unavailable on your machine:

```powershell
python bob_bb84.py --port 5001
```

Use the same port value on Alice.

## Wire Protocol (JSON lines)

All messages are newline-delimited JSON objects.

1. Alice -> Bob:

```json
{"type":"qubits","prep_bits":"01011","prep_bases":"+x+x+"}
```

2. Bob -> Alice:

```json
{"type":"bob_bases","bases":"x++x+"}
```

3. Alice -> Bob:

```json
{"type":"alice_bases","bases":"+x+x+"}
```

4. Bob -> Alice:

```json
{"type":"sifted_size","size":3}
```

5. Alice -> Bob (sample comparison for QBER check):

```json
{"type":"sample_check","indices":[0,2],"bits":"01"}
```

6. Bob -> Alice:

```json
{"type":"qber_result","qber":0.0,"status":"ok"}
```

or if eavesdropping is detected:

```json
{"type":"qber_result","qber":0.33,"status":"abort"}
```

7. Alice -> Bob (only if status is `ok`):

```json
{"type":"encrypted_message","format":"hex","ciphertext":"1a0b6f"}
```

Supported `format` values: `hex`, `base64`.

## Notes

- Eavesdropping alert threshold is `15%` QBER.
- Bob prints `Warning: Eavesdropping detected. Communication aborted.` when threshold is exceeded.
- XOR key is built from the sifted key after removing sample bits used for QBER checking.
