#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""닥터뮤지엄 3D AI 오피스 · 공개 저장소용 암호화 스크립트

index.html 은 로그인 전에는 아무 내용도 담고 있지 않습니다.
화면에 뿌릴 내용(KPI·멤버·대회의장 피드·체크리스트·ntfy 토픽)은
이 스크립트로 만든 secure.json (AES-256-GCM) 안에만 존재합니다.

[평소 사용법]
    python3 encrypt.py                       # content.plain.json -> secure.json
    python3 encrypt.py --snapshot daily-snapshot.json
    python3 encrypt.py --content content.plain.json --out secure.json

[비밀번호 찾는 순서]
    1) --password '...'
    2) 환경변수 OFFICE_PASSWORD
    3) 같은 폴더의 .office_pw 파일 (한 줄)

[업로드 금지 파일]
    content.plain.json, daily-snapshot.json, .office_pw
    → 저장소에는 secure.json 만 올립니다. (.gitignore 참고)

[암호 방식]
    키  : PBKDF2-HMAC-SHA256, 210,000회, salt 16바이트 (secure.json 에 저장)
    암호: AES-256-GCM, IV 12바이트(매번 새로), AAD = "drmuseum-office|v1|" + 아이디
    → 아이디나 비밀번호가 틀리면 복호화(인증 태그)가 실패합니다.

[참고]
    salt 는 secure.json 에 이미 있으면 그대로 재사용합니다(비밀번호가 같으면
    브라우저에 저장된 로그인 세션이 새 배포에서도 계속 유효). IV 는 항상 새로 만듭니다.
    salt 까지 새로 만들려면 --new-salt 를 붙이세요(그 경우 모두 다시 로그인).
"""

import argparse
import base64
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERATIONS = 210_000
AAD_PREFIX = "drmuseum-office|v1|"
HERE = Path(__file__).resolve().parent


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def find_password(cli_value):
    if cli_value:
        return cli_value
    env = os.environ.get("OFFICE_PASSWORD")
    if env:
        return env
    for name in (".office_pw", ".office_password"):
        p = HERE / name
        if p.exists():
            txt = p.read_text(encoding="utf-8").strip()
            if txt:
                return txt
    sys.exit("비밀번호를 찾지 못했습니다. --password / OFFICE_PASSWORD / .office_pw 중 하나를 사용하세요.")


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return kdf.derive(password.encode("utf-8"))


def main():
    ap = argparse.ArgumentParser(description="content.plain.json -> secure.json (AES-256-GCM)")
    ap.add_argument("--content", default=str(HERE / "content.plain.json"), help="평문 내용 JSON")
    ap.add_argument("--out", default=str(HERE / "secure.json"), help="출력할 암호문 JSON")
    ap.add_argument("--snapshot", default=None, help="함께 암호화해 넣을 daily-snapshot.json (선택)")
    ap.add_argument("--password", default=None, help="비밀번호 (없으면 환경변수/.office_pw)")
    ap.add_argument("--new-salt", action="store_true", help="salt 를 새로 만든다(모두 재로그인)")
    args = ap.parse_args()

    content_path = Path(args.content)
    if not content_path.exists():
        sys.exit(f"내용 파일이 없습니다: {content_path}")
    content = json.loads(content_path.read_text(encoding="utf-8"))

    if args.snapshot:
        snap_path = Path(args.snapshot)
        if not snap_path.exists():
            sys.exit(f"스냅샷 파일이 없습니다: {snap_path}")
        content["snapshot"] = json.loads(snap_path.read_text(encoding="utf-8"))

    user = str(content.get("user", "")).strip().lower()
    if not user:
        sys.exit("content 의 user(아이디)가 비어 있습니다.")

    out_path = Path(args.out)
    salt = None
    if out_path.exists() and not args.new_salt:
        try:
            old = json.loads(out_path.read_text(encoding="utf-8"))
            salt = base64.b64decode(old["kdf"]["salt"])
        except Exception:
            salt = None
    if salt is None:
        salt = os.urandom(16)

    key = derive_key(find_password(args.password), salt)
    iv = os.urandom(12)
    plaintext = json.dumps(content, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(key).encrypt(iv, plaintext, (AAD_PREFIX + user).encode("utf-8"))

    envelope = {
        "v": 1,
        "kdf": {"name": "PBKDF2", "hash": "SHA-256", "iter": ITERATIONS, "salt": b64e(salt)},
        "iv": b64e(iv),
        "ct": b64e(ct),
    }
    out_path.write_text(json.dumps(envelope, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"OK  {out_path}  ({out_path.stat().st_size:,} bytes)  아이디={user}  반복={ITERATIONS:,}")


if __name__ == "__main__":
    main()
