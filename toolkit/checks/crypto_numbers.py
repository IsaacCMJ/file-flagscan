"""Check: recognises a text file of named numbers as Diffie-Hellman or RSA (Step 56).

Why this exists
---------------
A crypto challenge often hands over a file of lines such as "n = 1234...". The names say which system it is,
and what gives the challenge away is usually a number that shouldn't be there (a private key) or one that is
too small. This check reads the names, says what it sees, and gives the calculation that uses it.

What it does, and does not do
-----------------------------
It reads "name = number" lines (or "name: number"; decimal, or hex after 0x), one number to a line. It speaks
only when a whole set of names is there and the main number (p or n) is big, so a settings file with n = 5 and
e = 3 is left alone. It never does the solving: the advice names the formula, and you run it (Isaac's choice).
A challenge's script (pow(g, a, p) in a .py file) isn't read either, only the numbers.
"""
import re

from ..filetype import to_utf8
from ..model import Finding, Kind
from . import check, step

MAX_LENGTH = 1_000_000   # a longer text is skipped: a file of numbers is a few KB
BIG_BITS = 64            # p (Diffie-Hellman) or n (RSA) must have at least this many bits to count
WEAK_N_BITS = 256        # an n this size or smaller can be factored on an ordinary computer
WEAK_P_BITS = 64         # a Diffie-Hellman p this size or smaller gives up its private keys quickly
SMALL_E = 7              # an e this small may leave a short message unprotected

# One "name = number" line. Python refuses to read a decimal number of more than 4,300 digits, so none is longer.
LINE = re.compile(r"^[ \t]*([A-Za-z_]\w{0,19})[ \t]*[:=][ \t]*(0[xX][0-9A-Fa-f]{1,8192}|[0-9]{1,4300})[ \t]*[,;]?[ \t\r]*$",
                  re.MULTILINE)
# Other names for the same RSA number. RSA's names are read in capitals too (N, E, C).
RSA_NAMES = {"n": "n", "modulus": "n", "e": "e", "c": "c", "ct": "c", "cipher": "c", "ciphertext": "c",
             "p": "p", "q": "q", "d": "d", "phi": "phi"}


def numbers_in(text):
    """{name: number} for every "name = number" line; the first one counts when a name comes twice."""
    found = {}
    for name, value in LINE.findall(text):
        found.setdefault(name, int(value, 16 if value[:2] in ("0x", "0X") else 10))
    return found


def _sizes(numbers):
    """"g (2 bits), p (1,048 bits)" for the numbers in order."""
    return ", ".join(f"{name} ({value.bit_length():,} bit{'s' if value.bit_length() != 1 else ''})"
                     for name, value in numbers.items())


def _report(system, numbers, warnings, advice):
    return [Finding(Kind.NOTE, f"looks like {system}: {_sizes(numbers)}", check="crypto_numbers"),
            *(Finding(Kind.WARNING, message, check="crypto_numbers") for message in warnings),
            *(Finding(Kind.NEXT, message, check="crypto_numbers") for message in advice)]


def diffie_hellman(numbers):
    """The findings when the names are Diffie-Hellman's: g, p and a public value. [] when they aren't.
    Capitals matter here: A and B are public (A = g^a mod p), a and b are the private keys behind them."""
    used = {name: numbers[name] for name in ("g", "p", "A", "B", "a", "b") if name in numbers}
    if not ("g" in used and "p" in used and ("A" in used or "B" in used)) or used["p"].bit_length() < BIG_BITS:
        return []
    warnings, advice = [], []
    use_it = "then look for how the key is used on the encrypted data (often XOR or AES)"
    private = [name for name in ("a", "b") if name in used]
    if private:
        keys = "the private key " + private[0] if len(private) == 1 else "both private keys, a and b,"
        warnings.append(f"{keys} {'is' if len(private) == 1 else 'are'} in the file, and should have stayed secret")
        # a private key works with the other side's public value: b with A, a with B
        pairs = [(other, mine) for other, mine in (("A", "b"), ("B", "a")) if other in used and mine in used]
        if pairs:
            advice.append(f"Work out the shared key in Python: pow({pairs[0][0]}, {pairs[0][1]}, p), {use_it}")
        else:
            other = {"a": "B", "b": "A"}[private[0]]
            advice.append(f"Find the other side's public value, {other}: the shared key is pow({other}, {private[0]}, p)")
    if used["p"].bit_length() <= WEAK_P_BITS:
        public = "A" if "A" in used else "B"
        warnings.append(f"p is only {used['p'].bit_length()} bits, which is small enough to break")
        if not private:
            advice.append(f"Work out the private key {public.lower()} from {public} (a discrete logarithm): "
                          f"discrete_log(p, {public}, g) in Python's sympy")
    if not advice:
        advice.append("Look for a private key (a or b) in the challenge's other files, and for how its script makes "
                      "the key: one cut down to a few bytes can be guessed")
    return _report("Diffie-Hellman", used, warnings, advice)


def rsa(numbers):
    """The findings when the names are RSA's: n (or p and q), a ciphertext c, and e or d. [] when they aren't."""
    used = {}
    for name, value in numbers.items():
        if name == name.lower() or name == name.upper():
            short = RSA_NAMES.get(name.lower())
            if short:
                used.setdefault(short, value)
    used = {name: used[name] for name in ("n", "e", "c", "p", "q", "d", "phi") if name in used}
    n = used.get("n") or used.get("p", 0) * used.get("q", 0)
    if "c" not in used or not ("e" in used or "d" in used) or n.bit_length() < BIG_BITS:
        return []
    # p and q count only when they really divide n: the letters may mean something else here
    factors = [name for name in ("p", "q") if 1 < used.get(name, 0) < n and n % used[name] == 0]
    warnings, advice = [], []
    message = "then turn the number m into text: m.to_bytes((m.bit_length() + 7) // 8, 'big')"
    missing_n = "" if "n" in used else "n = p * q; "
    if "d" in used:
        warnings.append("the private key d is in the file, and should have stayed secret")
        advice.append(f"Decrypt it in Python: {missing_n}m = pow(c, d, n), {message}")
    elif factors:
        both = len(factors) == 2 and used["p"] * used["q"] == n
        one = factors[0]
        other = {"p": "q", "q": "p"}[one]
        warnings.append("p and q, the secret factors of n, are in the file" if both else
                        f"{one}, a secret factor of n, is in the file")
        advice.append(f"Decrypt it in Python: {missing_n}{'' if both else f'{other} = n // {one}; '}"
                      f"d = pow(e, -1, (p - 1) * (q - 1)); m = pow(c, d, n), {message}")
    elif 1 < used.get("phi", 0) < n:
        warnings.append("phi is in the file, and should have stayed secret: it gives the private key")
        advice.append(f"Decrypt it in Python: d = pow(e, -1, phi); m = pow(c, d, n), {message}")
    else:
        if used["e"] == 1:
            warnings.append("e is 1, so nothing was encrypted: c is the message")
            advice.append("Turn the number c into text: c.to_bytes((c.bit_length() + 7) // 8, 'big')")
        elif used["e"] <= SMALL_E:
            warnings.append(f"e is only {used['e']}, which leaves a short message unprotected")
            advice.append(f"Try the plain root: when m^{used['e']} is smaller than n, m is the exact root number "
                          f"{used['e']} of c: integer_nthroot(c, {used['e']}) in Python's sympy, {message}")
        if n.bit_length() <= WEAK_N_BITS:
            warnings.append(f"n is only {n.bit_length()} bits, which is small enough to factor")
            advice.append("Factor n into p and q (factordb.com, or yafu), "
                          "then d = pow(e, -1, (p - 1) * (q - 1)) and m = pow(c, d, n)")
        if not advice:
            advice.append("Look n up on factordb.com: with its factors p and q, d = pow(e, -1, (p - 1) * (q - 1)) "
                          "and m = pow(c, d, n)")
    return _report("RSA", used, warnings, advice)


@check("crypto_numbers", about="Recognises a file of named numbers as Diffie-Hellman or RSA, and what gives it away",
       types=("text",), title="Crypto numbers")
def crypto_numbers(target, context):
    if len(target.data) > MAX_LENGTH:
        return [step("crypto_numbers", f"skipped: the text is over {MAX_LENGTH // 1_000_000} MB")]
    numbers = numbers_in(to_utf8(target.data).decode("utf-8", "replace").lstrip("\ufeff"))
    found = {"Diffie-Hellman": diffie_hellman(numbers), "RSA": rsa(numbers)}
    systems = [name for name, findings in found.items() if findings]
    if not systems:
        return [step("crypto_numbers", "not Diffie-Hellman or RSA numbers")]
    return [step("crypto_numbers", f"looks like {' and '.join(systems)} (see below)"),
            *(finding for name in systems for finding in found[name])]
