#!/usr/bin/env python3
"""Alice-side BB84 QKD client compatible with bob_bb84.py wire protocol."""

import argparse
import random
import socket
from typing import Dict, List, Sequence, Tuple

from qiskit import QuantumCircuit
from qiskit_aer import AerSimulator

HOST = "127.0.0.1"
PORT = 5000
DEFAULT_EVE_PROB = 0.0
SAMPLE_RATIO = 0.25


def send_json(sock_file, payload: Dict) -> None:
    sock_file.write((__import__("json").dumps(payload) + "\n").encode("utf-8"))
    sock_file.flush()


def recv_json(sock_file) -> Dict:
    raw = sock_file.readline()
    if not raw:
        raise ConnectionError("Connection closed by Bob.")
    return __import__("json").loads(raw.decode("utf-8").strip())


def random_bits(length: int) -> str:
    return "".join(random.choice("01") for _ in range(length))


def random_bases(length: int) -> str:
    return "".join(random.choice("+x") for _ in range(length))


def encode_qubit(bit: str, basis: str) -> QuantumCircuit:
    qc = QuantumCircuit(1, 1)
    if bit == "1":
        qc.x(0)
    if basis == "x":
        qc.h(0)
    return qc


def measure_qubit(circuit: QuantumCircuit, basis: str, simulator: AerSimulator) -> str:
    measured = circuit.copy()
    if basis == "x":
        measured.h(0)
    measured.measure(0, 0)
    result = simulator.run(measured, shots=1, memory=True).result()
    return result.get_memory(measured)[0]


def apply_intercept_resend(prep_bits: str, prep_bases: str, simulator: AerSimulator) -> Tuple[str, str]:
    """Simulate Eve by measuring in random bases and resending those states."""
    eve_bases = random_bases(len(prep_bits))
    resent_bits: List[str] = []

    for i in range(len(prep_bits)):
        alice_qubit = encode_qubit(prep_bits[i], prep_bases[i])
        eve_bit = measure_qubit(alice_qubit, eve_bases[i], simulator)
        resent_bits.append(eve_bit)

    return "".join(resent_bits), eve_bases


def sift_key(alice_bits: str, alice_bases: str, bob_bases: str) -> Tuple[List[int], str]:
    indices = [i for i, (a, b) in enumerate(zip(alice_bases, bob_bases)) if a == b]
    return indices, "".join(alice_bits[i] for i in indices)


def choose_sample_indices(size: int) -> List[int]:
    if size <= 1:
        return [0] if size == 1 else []
    sample_size = max(1, int(size * SAMPLE_RATIO))
    sample_size = min(sample_size, size)
    return sorted(random.sample(range(size), sample_size))


def bits_to_bytes(bits: str) -> bytes:
    if not bits:
        raise ValueError("Shared key is empty.")
    padded_len = ((len(bits) + 7) // 8) * 8
    padded_bits = bits.ljust(padded_len, "0")
    return bytes(int(padded_bits[i : i + 8], 2) for i in range(0, padded_len, 8))


def xor_encrypt(message: str, key_bits: str) -> bytes:
    key_bytes = bits_to_bytes(key_bits)
    plaintext = message.encode("utf-8")
    return bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(plaintext))


def run_alice(host: str, port: int, eve_prob: float) -> None:
    message = input("Enter message:\n").strip()
    if not message:
        print("Message is empty. Exiting.")
        return

    print("\nRunning BB84 protocol...")

    required_key_bits = len(message.encode("utf-8")) * 8
    qubit_count = max(128, required_key_bits * 4)

    alice_bits = random_bits(qubit_count)
    alice_bases = random_bases(qubit_count)

    simulator = AerSimulator()
    eve_active = random.random() < eve_prob

    if eve_active:
        prep_bits_for_bob, prep_bases_for_bob = apply_intercept_resend(alice_bits, alice_bases, simulator)
        print("Eve attempted interception...")
    else:
        prep_bits_for_bob, prep_bases_for_bob = alice_bits, alice_bases
        print("No interception this round.")

    with socket.create_connection((host, port), timeout=10) as sock:
        sock_file = sock.makefile("rwb")

        send_json(
            sock_file,
            {
                "type": "qubits",
                "prep_bits": prep_bits_for_bob,
                "prep_bases": prep_bases_for_bob,
            },
        )

        bob_basis_packet = recv_json(sock_file)
        if bob_basis_packet.get("type") != "bob_bases":
            raise ValueError("Expected packet type 'bob_bases'.")

        bob_bases = bob_basis_packet.get("bases", "")
        if len(bob_bases) != qubit_count:
            raise ValueError("Bob bases length mismatch.")

        send_json(sock_file, {"type": "alice_bases", "bases": alice_bases})

        sifted_size_packet = recv_json(sock_file)
        if sifted_size_packet.get("type") != "sifted_size":
            raise ValueError("Expected packet type 'sifted_size'.")

        bob_sifted_size = int(sifted_size_packet.get("size", 0))
        _, alice_sifted = sift_key(alice_bits, alice_bases, bob_bases)
        if len(alice_sifted) != bob_sifted_size:
            raise ValueError("Sifted size mismatch between Alice and Bob.")

        sample_indices = choose_sample_indices(len(alice_sifted))
        sample_bits = "".join(alice_sifted[i] for i in sample_indices)
        send_json(sock_file, {"type": "sample_check", "indices": sample_indices, "bits": sample_bits})

        qber_packet = recv_json(sock_file)
        if qber_packet.get("type") != "qber_result":
            raise ValueError("Expected packet type 'qber_result'.")

        qber = float(qber_packet.get("qber", 1.0))
        status = qber_packet.get("status", "abort")

        print(f"QBER: {qber:.2%}")
        if status != "ok":
            print("Eavesdropping detected. Key discarded.")
            return

        sample_set = set(sample_indices)
        shared_key = "".join(bit for i, bit in enumerate(alice_sifted) if i not in sample_set)
        if not shared_key:
            print("No key bits left after sample check. Key discarded.")
            return

        print("Shared key established.")

        ciphertext = xor_encrypt(message, shared_key)
        send_json(
            sock_file,
            {
                "type": "encrypted_message",
                "format": "hex",
                "ciphertext": ciphertext.hex(),
            },
        )

        print("Encrypted message sent to Bob.")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Alice client for BB84 QKD simulation.")
    parser.add_argument("--host", default=HOST, help=f"Bob host/IP (default: {HOST})")
    parser.add_argument("--port", type=int, default=PORT, help=f"Bob TCP port (default: {PORT})")
    parser.add_argument(
        "--eve-prob",
        type=float,
        default=DEFAULT_EVE_PROB,
        help="Probability of Eve intercept-resend attack in this run (0.0 to 1.0).",
    )
    args = parser.parse_args()
    if not (0.0 <= args.eve_prob <= 1.0):
        raise ValueError("--eve-prob must be between 0.0 and 1.0")
    return args


if __name__ == "__main__":
    args = parse_args()
    run_alice(args.host, args.port, args.eve_prob)
