import random
import secrets
import string


def make_reset(user):
    # ruleid: berite.python.insecure-random
    user.reset_token = "".join(random.choice(string.ascii_letters) for _ in range(32))
    # ruleid: berite.python.insecure-random
    otp = random.randint(100000, 999999)
    # ok: berite.python.insecure-random
    user.api_key = secrets.token_urlsafe(32)
    # ok: berite.python.insecure-random
    delay = random.uniform(0.1, 0.5)
    return otp, delay


def generate_password(length=12):
    # ruleid: berite.python.insecure-random
    return "".join(random.choices(string.ascii_letters + string.digits, k=length))


def shuffle_cards(cards):
    # ok: berite.python.insecure-random
    random.shuffle(cards)
    return cards
