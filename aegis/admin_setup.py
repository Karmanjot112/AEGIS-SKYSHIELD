"""Interactive, local administrator bootstrap; secrets are written only to the protected env file."""
import getpass, os, re, secrets, stat, tempfile
from pathlib import Path
import pyotp
from passlib.hash import argon2

def _set_env_value(lines, key, value):
    prefix = key + '='
    replacement = prefix + value
    found = False
    output = []
    for line in lines:
        if line.startswith(prefix):
            if not found: output.append(replacement)
            found = True
        else: output.append(line)
    if not found: output.append(replacement)
    return output

def bootstrap_admin(env_file=None):
    state = Path(os.getenv('AEGIS_STATE_DIR', '/var/lib/aegis-skyshield'))
    path = Path(env_file or os.getenv('AEGIS_ENV_FILE', str(state / '.env')))
    if not path.is_file(): raise SystemExit(f'Protected environment file not found: {path}')
    raw = path.read_text(encoding='utf-8')
    if 'AEGIS_ADMIN_USERNAME=' in raw and 'AEGIS_ADMIN_PASSWORD_HASH=' in raw and 'AEGIS_ADMIN_TOTP_SECRET=' in raw:
        if all(line.split('=',1)[1].strip() for line in raw.splitlines() if line.startswith(('AEGIS_ADMIN_USERNAME=','AEGIS_ADMIN_PASSWORD_HASH=','AEGIS_ADMIN_TOTP_SECRET='))):
            raise SystemExit('Administrator is already configured. Use the documented credential-rotation procedure.')
    username = input('Administrator username: ').strip()
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,64}', username): raise SystemExit('Use 3-64 letters, numbers, dot, underscore, or hyphen.')
    password = getpass.getpass('Administrator password (minimum 12 characters): ')
    confirm = getpass.getpass('Confirm password: ')
    if len(password) < 12 or password != confirm: raise SystemExit('Password confirmation failed or password is too short.')
    secret = pyotp.random_base32()
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name='AEGIS SKYSHIELD')
    print('\nAdd this account to an authenticator app using the provisioning URI below:')
    print(uri)
    print('\nEnter the current six-digit authenticator code to confirm enrollment.')
    code = input('TOTP code: ').strip()
    if not pyotp.TOTP(secret).verify(code, valid_window=1): raise SystemExit('TOTP confirmation failed; no administrator was created.')
    lines = raw.splitlines()
    lines = _set_env_value(lines, 'AEGIS_ADMIN_USERNAME', username)
    lines = _set_env_value(lines, 'AEGIS_ADMIN_PASSWORD_HASH', argon2.hash(password))
    lines = _set_env_value(lines, 'AEGIS_ADMIN_TOTP_SECRET', secret)
    original = path.stat()
    fd, temporary = tempfile.mkstemp(prefix='.aegis-env-', dir=str(path.parent), text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write('\n'.join(lines) + '\n')
            stream.flush(); os.fsync(stream.fileno())
        os.chmod(temporary, stat.S_IMODE(original.st_mode))
        os.chown(temporary, original.st_uid, original.st_gid)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)
    print('Administrator created. Keep your authenticator and recovery access secure.')
    print('Restart the API service to load the new administrator configuration.')