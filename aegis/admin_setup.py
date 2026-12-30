"""Interactive, local administrator bootstrap; secrets are written only to the protected env file."""
import getpass, os, re, secrets, stat, tempfile
from pathlib import Path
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
    values = {line.split('=', 1)[0]: line.split('=', 1)[1].strip() for line in raw.splitlines() if '=' in line}
    if values.get('AEGIS_ADMIN_USERNAME') and values.get('AEGIS_ADMIN_PASSWORD_HASH'):
        raise SystemExit('Administrator is already configured. Use the documented credential-rotation procedure.')
    username = input('Administrator username: ').strip()
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,64}', username): raise SystemExit('Use 3-64 letters, numbers, dot, underscore, or hyphen.')
    password = getpass.getpass('Administrator password (minimum 12 characters): ')
    confirm = getpass.getpass('Confirm password: ')
    if len(password) < 12 or password != confirm: raise SystemExit('Password confirmation failed or password is too short.')
    lines = raw.splitlines()
    lines = _set_env_value(lines, 'AEGIS_ADMIN_USERNAME', username)
    lines = _set_env_value(lines, 'AEGIS_ADMIN_PASSWORD_HASH', argon2.hash(password))
    lines = _set_env_value(lines, 'AEGIS_ADMIN_TOTP_SECRET', '')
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
    print('Administrator created. Protect the password and keep an encrypted backup of the protected environment file.')
    print('Restart the API service to load the new administrator configuration.')