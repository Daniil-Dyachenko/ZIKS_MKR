import os
import math
import string
from collections import Counter

ALPHABET = string.ascii_uppercase
ENGLISH_FREQ = {
    'A': 8.167, 'B': 1.492, 'C': 2.782, 'D': 4.253, 'E': 12.702,
    'F': 2.228, 'G': 2.015, 'H': 6.094, 'I': 6.966, 'J': 0.153,
    'K': 0.772, 'L': 4.025, 'M': 2.406, 'N': 6.749, 'O': 7.507,
    'P': 1.929, 'Q': 0.095, 'R': 5.987, 'S': 6.327, 'T': 9.056,
    'U': 2.758, 'V': 0.978, 'W': 2.360, 'X': 0.150, 'Y': 1.974,
    'Z': 0.074,
}


def prepare_text(text: str) -> str:
    return ''.join(c.upper() for c in text if c.isalpha())


def vigenere_encrypt(plaintext: str, key: str) -> str:
    pt = prepare_text(plaintext)
    kt = prepare_text(key)
    if not kt:
        raise ValueError("Ключ не може бути порожнім.")
    ct = []
    for i, ch in enumerate(pt):
        shift = ALPHABET.index(kt[i % len(kt)])
        enc = (ALPHABET.index(ch) + shift) % 26
        ct.append(ALPHABET[enc])
    return ''.join(ct)


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    ct = prepare_text(ciphertext)
    kt = prepare_text(key)
    if not kt:
        raise ValueError("Ключ не може бути порожнім.")
    pt = []
    for i, ch in enumerate(ct):
        shift = ALPHABET.index(kt[i % len(kt)])
        dec = (ALPHABET.index(ch) - shift + 26) % 26
        pt.append(ALPHABET[dec])
    return ''.join(pt)


def index_of_coincidence(text: str) -> float:
    n = len(text)
    if n < 2:
        return 0.0
    counts = Counter(text)
    return sum(v * (v - 1) for v in counts.values()) / (n * (n - 1))


def find_repeated_sequences(text: str, seq_len: int = 3):
    positions = {}
    for i in range(len(text) - seq_len + 1):
        seq = text[i:i + seq_len]
        positions.setdefault(seq, []).append(i)
    repeats = {s: ps for s, ps in positions.items() if len(ps) > 1}
    distances = []
    for ps in repeats.values():
        for i in range(len(ps) - 1):
            distances.append(ps[i + 1] - ps[i])
    return distances


def gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def most_likely_key_length(distances: list, max_len: int = 20) -> list:
    if not distances:
        return []
    gcd_counts = Counter()
    for d in distances:
        for l in range(2, max_len + 1):
            if d % l == 0:
                gcd_counts[l] += 1
    return [k for k, _ in gcd_counts.most_common(5)]


def ic_for_key_length(ciphertext: str, key_len: int) -> float:
    ics = []
    for i in range(key_len):
        sub = ciphertext[i::key_len]
        ics.append(index_of_coincidence(sub))
    return sum(ics) / len(ics) if ics else 0.0


def guess_key_length(ciphertext: str, max_len: int = 20) -> int:
    best_len, best_diff = 1, float('inf')
    for l in range(1, max_len + 1):
        ic = ic_for_key_length(ciphertext, l)
        diff = abs(ic - 0.065)
        if diff < best_diff:
            best_diff, best_len = diff, l
    return best_len


def frequency_attack_single(subtext: str) -> str:
    counts = Counter(subtext)
    most_common_char = counts.most_common(1)[0][0]
    shift = (ALPHABET.index(most_common_char) - ALPHABET.index('E') + 26) % 26
    return ALPHABET[shift]


def frequency_attack(ciphertext: str, key_len: int) -> str:
    key = []
    for i in range(key_len):
        sub = ciphertext[i::key_len]
        key.append(frequency_attack_single(sub))
    return ''.join(key)


def frequency_table(text: str) -> dict:
    n = len(text)
    counts = Counter(text)
    return {ch: round(counts.get(ch, 0) / n * 100, 2) for ch in ALPHABET}


def encrypt_file(input_path: str, output_path: str, key: str) -> None:
    with open(input_path, 'r', encoding='utf-8') as f:
        plaintext = f.read()
    ciphertext = vigenere_encrypt(plaintext, key)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(ciphertext)
    print(f"    Зашифровано: {input_path} - {output_path}")


def decrypt_file(input_path: str, output_path: str, key: str) -> None:
    with open(input_path, 'r', encoding='utf-8') as f:
        ciphertext = f.read()
    plaintext = vigenere_decrypt(ciphertext, key)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(plaintext)
    print(f"    Дешифровано: {input_path} - {output_path}")


def run_demo():
    INPUT_FILE = "plaintext.txt"
    KEY = "SECURITY"

    if not os.path.exists(INPUT_FILE):
        print(f"    Файл '{INPUT_FILE}' не знайдено!")
        print(f"    Створіть файл '{INPUT_FILE}' у папці проєкту та запустіть знову.")
        return

    with open(INPUT_FILE, 'r', encoding='utf-8') as f:
        sample_text = f.read()

    if not prepare_text(sample_text):
        print(f"    Файл '{INPUT_FILE}' не містить літер для шифрування.")
        return

    print("\nШИФР ВІЖЕНЕРА:")
    print(f"Вхідний файл: {INPUT_FILE}")
    print(f"Ключ        : {KEY}")
    print(f"\nВідкритий текст (перші 80 символів):\n{sample_text[:80]}...")

    ciphertext = vigenere_encrypt(sample_text, KEY)
    print("\nШИФРОТЕКСТ")
    print(ciphertext[:100], "...")

    decrypted = vigenere_decrypt(ciphertext, KEY)
    print("\nДЕШИФРОВАНИЙ ТЕКСТ (перші 80 символів)")
    print(decrypted[:80], "...")

    match = prepare_text(sample_text) == decrypted
    print(f"\n Збіг оригіналу та дешифрованого: {match}")


    print("\nКРИПТОГРАФІЧНИЙ АНАЛІЗ")

    pt_clean = prepare_text(sample_text)
    ic_pt = index_of_coincidence(pt_clean)
    ic_ct = index_of_coincidence(ciphertext)
    print(f"IC відкритого тексту : {ic_pt:.4f}  (еталон англ. ≈ 0.0650)")
    print(f"IC шифротексту       : {ic_ct:.4f}  (еталон випадк. ≈ 0.0385)")

    print("\nТЕСТ КАСІСКІ")
    distances = find_repeated_sequences(ciphertext, seq_len=3)
    likely_lens = most_likely_key_length(distances)
    print(f"Відстані між повторами: {distances[:15]} ...")
    print(f"Ймовірні довжини ключа (Касіскі): {likely_lens}")

    print("\nIC-МЕТОД — ВИЗНАЧЕННЯ ДОВЖИНИ КЛЮЧА")
    best_ic_len = guess_key_length(ciphertext, max_len=15)
    for l in range(1, 13):
        ic = ic_for_key_length(ciphertext, l)
        marker = " - найкращий" if l == best_ic_len else ""
        print(f"  Довжина {l:2d}: IC = {ic:.4f}{marker}")
    print(f"\nВизначена довжина ключа: {best_ic_len}")

    print("\nЧАСТОТНИЙ АНАЛІЗ — ВІДНОВЛЕННЯ КЛЮЧА")
    guessed_key = frequency_attack(ciphertext, best_ic_len)
    print(f"Відновлений ключ : {guessed_key}")
    print(f"Справжній ключ   : {KEY}")

    print("\nЧАСТОТНА ТАБЛИЦЯ ШИФРОТЕКСТУ")
    freq = frequency_table(ciphertext)
    for ch, pct in freq.items():
        print(f"  {ch}: {pct:5.2f}%")

    encrypt_file(INPUT_FILE,       "encrypted.txt", KEY)
    decrypt_file("encrypted.txt",  "decrypted.txt", KEY)


if __name__ == "__main__":
    run_demo()