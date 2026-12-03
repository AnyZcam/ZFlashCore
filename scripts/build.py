#!/usr/bin/env python3
"""Build one payload profile in an isolated carrier tree and collect its artifacts."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import shutil
import struct
import sys
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROFILES = {
    'zr': ('n', 'c', 'b5', 'a'),
}
DISPLAY_MODELS = {
    'zr': 'M1',
}

# The ZR CF reader clears 64 bytes for its ASCII path. The drive prefix
# takes three bytes and the NUL takes one. The extension counts too.
ZR_CARD_BASENAME_BYTES = 60
EG_PROGRAM_BYTES = {'control': 256, 'batch': 2048, 'unit': 131072}


def card_image_name(model, label, options, tag):
    tail = '-' + tag if tag else ''
    name = f'SAPPLED-{model.upper()}-{label}{options}{tail}.BIN'
    if model != 'zr':
        return name
    if not all(c.isascii() and (c.isalnum() or c in '-_.') for c in tag):
        raise ValueError('ZR --name must use ASCII letters, digits, dots, underscores or hyphens')
    if len(name) <= ZR_CARD_BASENAME_BYTES:
        return name
    short = {'HISTTRIAL': 'HIST', 'FLASHTRIAL': 'FLASH', 'FRAMED': 'FRM',
             'PULLPERF': 'PULL', 'EGCONTROL': 'EGCTL', 'EGBATCH': 'EGB'}
    compact = ''.join('-' + short.get(token, token) for token in options.split('-') if token)
    name = f"SAPPLED-ZR-{label.removeprefix('MILESTONE-')}{compact}{tail}.BIN"
    if len(name) > ZR_CARD_BASENAME_BYTES:
        raise ValueError(f'ZR card filename is {len(name)} bytes after shortening profile labels; '
                         f'use a shorter --name to fit {ZR_CARD_BASENAME_BYTES} bytes including .BIN')
    return name


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git_build_state(repo_root=ROOT):
    """Return (git_commit_40hex_or_empty, dirty_bool) for repo_root."""
    try:
        head = subprocess.check_output(
            ['git', '-C', str(repo_root), 'rev-parse', 'HEAD'],
            stderr=subprocess.DEVNULL, text=True).strip().lower()
    except (OSError, subprocess.CalledProcessError):
        return '', True
    if len(head) != 40 or any(c not in '0123456789abcdef' for c in head):
        return '', True
    try:
        tracked = subprocess.check_output(
            ['git', '-C', str(repo_root), 'status', '--porcelain', '--untracked-files=no'],
            stderr=subprocess.DEVNULL, text=True).strip()
        untracked = subprocess.check_output(
            ['git', '-C', str(repo_root), 'ls-files', '--others', '--exclude-standard',
             '--', 'payload', 'scripts'],
            stderr=subprocess.DEVNULL, text=True).strip()
        dirty = bool(tracked or untracked)
    except (OSError, subprocess.CalledProcessError):
        dirty = True
    return head, dirty


def build_utc_now():
    """Return (epoch_int, iso_utc_str). Honors SOURCE_DATE_EPOCH when set."""
    raw = os.environ.get('SOURCE_DATE_EPOCH', '').strip()
    epoch = int(raw) if raw else int(time.time())
    if epoch < 0:
        raise ValueError('SOURCE_DATE_EPOCH must be non-negative')
    iso = datetime.fromtimestamp(epoch, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    return epoch, iso


def _c_byte_array(hex_str, nbytes):
    raw = bytes.fromhex(hex_str) if hex_str else bytes(nbytes)
    if len(raw) != nbytes:
        raise ValueError(f'expected {nbytes} bytes, got {len(raw)}')
    return '{' + ','.join(f'0x{b:02x}' for b in raw) + '}'


def _c_ascii_array(text, nbytes):
    raw = text.encode('ascii')
    if len(raw) >= nbytes:
        raise ValueError(f'stamp {text!r} exceeds {nbytes - 1} ASCII bytes')
    padded = raw + bytes(nbytes - len(raw))
    return '{' + ','.join(f'0x{b:02x}' for b in padded) + '}'


def read_release_stamp(repo_root=ROOT, model='zr', product=None, version=None, display_model=None, stamp_file=None):
    """Load product/version/model release stamp from VERSION or explicit stamp file (no git dependency)."""
    stamp = {}
    if stamp_file:
        raw = Path(stamp_file).read_text(encoding='utf-8').strip()
        if raw.startswith('{'):
            stamp = json.loads(raw)
        else:
            for line in raw.splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                k, _, v = line.partition('=')
                if v:
                    stamp[k.strip().lower()] = v.strip()
    ver_file = Path(repo_root) / 'VERSION'
    file_ver = ver_file.read_text(encoding='utf-8').strip().splitlines()[0].strip() if ver_file.is_file() else '0.0.0'
    prod = (product or stamp.get('product') or 'ZFlashCore').strip()
    ver = (version or stamp.get('version') or file_ver).strip()
    dmod = (display_model or stamp.get('model') or DISPLAY_MODELS.get(model, model.upper())).strip()
    bdate = (stamp.get('date') or '').strip()
    return {'product': prod, 'version': ver, 'model': dmod, 'date': bdate}


def format_build_version_header(git_hash, dirty, inputs_hash, utc_epoch, utc_str,
                                product='ZFlashCore', release_version='0.1.0',
                                display_model='M1', build_date=''):
    inputs_valid = bool(inputs_hash and len(inputs_hash) == 64)
    inputs_short = inputs_hash[:8] if inputs_valid else '00000000'
    bdate = build_date or utc_str[:10]
    release_label = f'{product} {release_version}'
    tag = f'{release_version} i{inputs_short}'
    banner = f'{product} {release_version} ({display_model} {bdate}) [i{inputs_short}]'
    header = (
        '/* Generated by scripts/build.py; release build-version identity. */\n'
        '#ifndef SAPP_BUILD_VERSION_H\n'
        '#define SAPP_BUILD_VERSION_H\n'
        f'#define SAPP_BUILD_PRODUCT "{product}"\n'
        f'#define SAPP_BUILD_VERSION "{release_version}"\n'
        f'#define SAPP_BUILD_DISPLAY_MODEL "{display_model}"\n'
        f'#define SAPP_BUILD_DATE "{bdate}"\n'
        '#define SAPP_BUILD_RELEASE 1u\n'
        f'#define SAPP_BUILD_GIT_BYTES {_c_ascii_array(release_label, 20)}\n'
        f'#define SAPP_BUILD_GIT_SHORT "{release_version}"\n'
        '#define SAPP_BUILD_GIT_VALID 0u\n'
        f'#define SAPP_BUILD_INPUTS_BYTES {_c_byte_array(inputs_hash if inputs_valid else "", 32)}\n'
        f'#define SAPP_BUILD_INPUTS_SHORT "{inputs_short}"\n'
        f'#define SAPP_BUILD_INPUTS_VALID {1 if inputs_valid else 0}u\n'
        f'#define SAPP_BUILD_UTC_EPOCH UINT64_C({int(utc_epoch)})\n'
        f'#define SAPP_BUILD_UTC_STR "{utc_str}"\n'
        '#define SAPP_BUILD_DIRTY 0u\n'
        f'#define SAPP_BUILD_TAG "{tag}"\n'
        f'#define SAPP_BUILD_BANNER "{banner}"\n'
        '#endif\n'
    )
    return header, tag, banner


def compute_inputs_sha256(work, model, profile, env):
    model_arg = "'zr'" if (model, profile) == ('zr', 'n') else 'None'
    code = f'import make_nand_build_hash as m; print(m.identity({model_arg})[1])'
    return subprocess.check_output(
        [sys.executable, '-c', code], cwd=work, env=env, text=True).strip()


def stage_eg_perf(work, mode):
    subprocess.run(['git', 'apply', '--whitespace=error', str(ROOT/'scripts/profiles/eg-perf.patch')],
                   cwd=work, check=True)
    header = work/'client_flash_seq.h'
    text = header.read_text()
    marker = '#define EG_BATCH_BYTES 256u'
    if text.count(marker) != 1:
        raise ValueError('EG profile has an unexpected batch definition')
    if mode == 'batch':
        header.write_text(text.replace(marker, '#define EG_BATCH_BYTES 2048u'))
    elif mode == 'unit':
        subprocess.run(['git', 'apply', '--whitespace=error', str(ROOT/'scripts/profiles/eg-unit.patch')],
                       cwd=work, check=True)


def verify_surface(elf_file, image, dev, text_shell, nand_history_trial, model, profile, flash_scratch_trial, wcid,
                   pull_perf=False, pull_return_service=False, eg_unit=False, build_meta=None):
    # Use the same ELF reader as the carrier packer. Verify published names,
    # IDs, flags and pointers at their actual addresses in the packaged BIN.
    sys.path.insert(0, str(ROOT / 'payload'))
    from verify_build import ELF
    elf = ELF(elf_file)
    raw = image.read_bytes()
    base = elf.addr('__image_start') - 0x1600
    if model == 'zr' and (len(raw) != elf.addr('__image_end') - base or
                          len(raw) > elf.addr('__sapp_image_limit')):
        raise ValueError('packaged ZR file differs from its linked length or exceeds the linked image limit')

    def installed(addr, n):
        data = elf.at(addr, n)
        if addr < base or raw[addr-base:addr-base+n] != data:
            raise ValueError('packaged command policy differs from ELF')
        return data

    cap = installed(elf.addr('sapp_wire_policy'), 12)
    poweroff = dev and (model, profile) == ('zr', 'n')
    if ('zr_loader_power_exit' in elf.symbols) != poweroff:
        raise ValueError('unexpected stock poweroff capability')
    if poweroff:
        tail = elf.symbols['zr_loader_power_exit']
        code = installed(tail['value'], tail['size'])
        if hashlib.sha256(code).hexdigest() != '6c00f0778792bfca84cce1c55dd459a013165dd8461a597e96dc0f96fb61d16f':
            raise ValueError('packaged poweroff sequence differs from the stock loader')
    eg_feeder = eg_unit or (model, profile) == ('zr', 'n')
    if ('probe_eg_feed_page' in elf.symbols) != eg_feeder:
        raise ValueError('linked EG feeder differs from the selected profile')
    if eg_feeder:
        if elf.addr('__nor_upload_end') - elf.addr('__nor_upload_start') != EG_PROGRAM_BYTES['unit']:
            raise ValueError('unit profile requires exactly one existing NOR staging unit')
        if installed(elf.addr('probe_eg_store_insn'), 4) != bytes.fromhex('0a4400b8'):
            raise ValueError('EG feeder lacks its marked 32-bit aperture store')
    if ('perf_pull_encode' in elf.symbols) != pull_perf:
        raise ValueError('linked card-pull profiler differs from the selected profile')
    if ('nvme_card_pull_read' in elf.symbols) != pull_return_service:
        raise ValueError('linked card-pull USB service policy differs from selected profile')
    wcid_sizes = dict(wcid_bos=33, wcid_string=18, wcid_os2=170, wcid_compat1=64, wcid_props1=146)
    linked_wcid = wcid_sizes.keys() & elf.symbols.keys()
    if linked_wcid != (set(wcid_sizes) if wcid else set()):
        raise ValueError('linked WCID descriptors differ from selected USB profile')
    for name in linked_wcid:
        length = wcid_sizes[name]
        if elf.symbols[name]['size'] != length:
            raise ValueError(f'incorrect size for {name}')
        installed(elf.addr(name), length)
    if (installed(elf.addr('device_descriptor'), 4)[2:] != bytes((int(wcid), 2)) or
            installed(elf.addr('config_descriptor'), 5)[2:] != bytes((84 if wcid else 75, 0, 3 if wcid else 2))):
        raise ValueError('USB profile differs in the packaged BIN')
    flash_file = (model, profile) == ('zr', 'n')
    trial_workers = {'patch_job_start_flash', 'flash_trial_step'}
    file_workers = {'patch_job_start_flash_file', 'flash_file_step'}
    if trial_workers.intersection(elf.symbols) != (trial_workers if flash_scratch_trial else set()):
        raise ValueError('linked scratch worker differs from the selected build profile')
    if file_workers.intersection(elf.symbols) != (file_workers if flash_file else set()):
        raise ValueError('linked flash-file worker differs from the selected build profile')
    if ('flash_sequence_step' in elf.symbols) != (flash_scratch_trial or flash_file):
        raise ValueError('linked flash sequencer differs from the selected build profile')
    if cap != b'SAPPCAP'+bytes((1, int(dev), int(text_shell), int(nand_history_trial), 5)):
        raise ValueError('compiled capability mismatch')
    table = elf.symbols['client_ops']
    names = []
    for address, op in struct.iter_unpack('<QI4x', installed(table['value'], table['size'])):
        size = 0
        while size < 16 and installed(address+size, 1) != b'\0':
            size += 1
        if size == 16 or op != len(names)+1:
            raise ValueError('invalid public operation table')
        names.append(installed(address, size).decode('ascii'))
    if names != ['ver', 'info', 'patch', 'revert', 'flash']:
        raise ValueError(f'unapproved client operations: {names}')
    if not dev:
        forbidden = {'nand_ftl_command','nand_write_command','nand_command','inp_command',
                     'noc_command','xfer_start','nor_command','probe_command','nor_dump_step',
                     'sap1_dev_execute','shell_dev_start'}
        leaked = forbidden.intersection(elf.symbols)
        if leaked:
            raise ValueError(f'developer entry points in client build: {sorted(leaked)}')
    backends = [name for bit, name in enumerate(('nor', 'nisi')) if cap[10] & (1 << bit)]
    ops = installed(elf.addr('sapp_framed_ops'), 32)
    routed = [i for i in range(256) if ops[i // 8] & (1 << (i % 8))]
    expected = [1, 2, 3, 4, *range(0x10, 0x19), *range(0x22, 0x27), 0x29]
    if dev:
        expected.extend([0x27, 0x28])
        expected.sort()
        expected.extend(range(0x30, 0x37))
        expected.extend(range(0x3c, 0x3f))
        if profile in ('n', 'shell'):
            expected.extend([*range(0x40, 0x4e), 0x50, 0x51, 0x54])
        if profile == 'n':
            expected.extend([0x55, 0x56])
        if profile == 'c':
            expected.extend(range(0x60, 0x64 if model == 'zr' else 0x63))
    if routed != expected:
        raise ValueError('SAP1 route bitmap differs from the installed executor')
    if ('client_parse' in elf.symbols) != text_shell:
        raise ValueError('linked text grammar differs from the selected transport')
    if build_meta is not None:
        ident = installed(elf.addr('sapp_build_identity'), 112)
        schema, flags, prof_id, r0, r1, epoch = struct.unpack_from('<BBBBIQ', ident, 0)
        want_prof = {'n': 1, 'c': 2, 'shell': 3}.get(profile, 0)
        want_flags = ((4 if build_meta['inputs_sha256'] else 0) |
                      (8 if dev else 0) |
                      (16 if text_shell else 0) |
                      (32 if wcid else 0) |
                      64)
        rel_label = f"{build_meta['product']} {build_meta['version']}".encode('ascii')
        want_git = rel_label + bytes(20 - len(rel_label))
        want_inp = bytes.fromhex(build_meta['inputs_sha256']) if build_meta['inputs_sha256'] else bytes(32)
        want_utc = build_meta['build_utc'].encode('ascii')
        want_model = build_meta['display_model'].encode('ascii')
        if (schema != 1 or flags != want_flags or prof_id != want_prof or r0 != 0 or r1 != 0 or
                epoch != build_meta['build_utc_epoch'] or
                ident[16:36] != want_git or ident[36:68] != want_inp or
                ident[68:92].split(b'\0', 1)[0] != want_utc or
                ident[92:108].split(b'\0', 1)[0] != want_model or
                ident[108:112] != bytes(4)):
            raise ValueError('packaged sapp_build_identity differs from build metadata')
    return names, backends, routed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', required=True, choices=PROFILES)
    parser.add_argument('--name', default='', help='extra image tag, e.g. ICACHE')
    parser.add_argument('--milestone', '--profile', choices=['n', 'c', 'a', 'b5', 'shell', 'usb', 'fatfs'],
                        help='defaults to N on configured models')
    parser.add_argument('--dev-extract', action='store_true', help='build the full developer command surface')
    parser.add_argument('--eg-perf', choices=EG_PROGRAM_BYTES,
                        help='time ZR scratch EG programming in 256-byte, 2 KiB or whole-unit sessions')
    parser.add_argument('--wcid', action='store_true', help='advertise the EP0-only WinUSB status interface')
    parser.add_argument('--pull-perf', action='store_true', help='append stage timings to developer SAP1 card-pull FIN')
    parser.add_argument('--pull-service-trial', action='store_true',
                        help='retain the POLL tag on a profiled build (RET1 is standard on ZR-N developer card pull)')
    parser.add_argument('--nand-history-trial', action='store_true',
                        help='enable NAND-backed NOR patch/revert for the ZR milestone-N trial')
    parser.add_argument('--text-shell', action=argparse.BooleanOptionalAction, default=False,
                        help='start shell profiles at the legacy CDC text prompt (default: SAP1 HELLO)')
    parser.add_argument('--flash-scratch-trial', action='store_true',
                        help='enable only the fixed ZR unit 885 and LPN 5000 update-sequence trial')
    parser.add_argument('--product', default='', help='override release product name (default: ZFlashCore)')
    parser.add_argument('--release-version', default='', help='override release version (default: VERSION file)')
    parser.add_argument('--display-model', default='', help='override display model label (default: M1)')
    parser.add_argument('--stamp-file', default='', help='optional JSON or key=value release stamp file')
    args = parser.parse_args()
    model = args.model
    profiles = PROFILES[model]
    profile = args.milestone or profiles[0]
    if profile not in profiles:
        parser.error(f'{model} supports {", ".join(profiles)}')
    if args.nand_history_trial and (model, profile) != ('zr', 'n'):
        parser.error('--nand-history-trial requires --model zr --profile n')
    if args.flash_scratch_trial and (model, profile) != ('zr', 'n'):
        parser.error('--flash-scratch-trial requires --model zr --profile n')

    variant = 'C2' if profile == 'c' else profile.upper()
    if profile in ('fatfs', 'usb', 'shell'):
        flags = [] if profile == 'fatfs' else ['--' + profile]
        stem = '' if profile == 'fatfs' else '-' + profile
        build_dir = 'build' + stem
        binary = Path('payload' + stem)
        label = variant
    else:
        flags = ['--milestone-' + profile]
        build_dir = f'build-{model}-milestone-{variant.lower()}'
        binary = Path(build_dir) / 'payload'
        label = 'MILESTONE-' + variant
    app = profile in ('c', 'n', 'shell')
    if args.wcid and not app:
        parser.error('--wcid requires a shell profile with the EP0 status observer')
    if args.pull_perf and not (app and args.dev_extract):
        parser.error('--pull-perf requires a developer shell with SAP1 card pull')
    if args.pull_service_trial and not (args.pull_perf and (model, profile) == ('zr', 'n') and not args.text_shell):
        parser.error('--pull-service-trial requires a framed ZR milestone-N --pull-perf build')
    # Only the framed CARD_PULL body opts in, including after a text-to-SAP1 upgrade.
    pull_return_service = args.dev_extract and (model, profile) == ('zr', 'n')
    if args.eg_perf and not (args.dev_extract and args.flash_scratch_trial):
        parser.error('--eg-perf requires --dev-extract --flash-scratch-trial on ZR milestone N')
    suffix = '-DEV' if args.dev_extract else ''
    if args.nand_history_trial:
        flags.insert(0, '--nand-history-trial')
        suffix += '-HISTTRIAL'
    if args.flash_scratch_trial:
        suffix += '-FLASHTRIAL'
    if app and not args.text_shell:
        suffix += '-FRAMED'
    if args.wcid:
        suffix += '-WCID'
    if args.pull_perf:
        suffix += '-PULLPERF'
    if args.pull_service_trial:
        suffix += '-POLL'
    if args.eg_perf:
        suffix += '-EG' + args.eg_perf.upper()
    try:
        image = card_image_name(model, label, suffix, args.name)
    except ValueError as err:
        parser.error(str(err))
    if args.name:
        suffix += '-' + args.name
    out = ROOT / 'out' / f'{model}-{variant.lower()}{suffix.lower()}'
    out.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=f'sappos-{model}-') as tmp:
        work = Path(tmp) / 'build/payload'
        ignore = shutil.ignore_patterns('__pycache__', '*.pyc', 'evidence', 'build', 'build-*')
        shutil.copytree(ROOT / 'payload', work, ignore=ignore)
        if args.pull_perf:
            # NAND embeds the hash of its source files, including inactive C branches.
            # Instrument only the isolated copy so unprofiled BINs stay byte-identical.
            subprocess.run(['git','apply','--whitespace=error',str(ROOT/'scripts/profiles/pull-perf.patch')],
                           cwd=work,check=True)
        if pull_return_service:
            subprocess.run(['git', 'apply', '--whitespace=error', str(ROOT/'scripts/profiles/pull-service-trial.patch')],
                           cwd=work, check=True)
        if args.eg_perf:
            stage_eg_perf(work, args.eg_perf)
        pass  # Model bring-up assembly is self-contained under payload/
        env = dict(os.environ, USB_PORTPARAM='0', PYTHONDONTWRITEBYTECODE='1',
                   PAYLOAD_USB_WCID=str(int(args.wcid)),
                   PAYLOAD_FLASH_SCRATCH_TRIAL=str(int(args.flash_scratch_trial)),
                   PAYLOAD_NAND_HISTORY_QUALIFIED=str(int(args.nand_history_trial)),
                   PAYLOAD_NISI_QUALIFIED='0',
                   PAYLOAD_DEV_EXTRACT=str(int(args.dev_extract)), PAYLOAD_TEXT_SHELL=str(int(args.text_shell)))
        stamp = read_release_stamp(ROOT, model, product=args.product or None,
                                   version=args.release_version or None,
                                   display_model=args.display_model or None,
                                   stamp_file=args.stamp_file or None)
        git_commit, git_dirty = '', False
        utc_epoch, utc_iso = build_utc_now()
        build_date = stamp['date'] or utc_iso[:10]
        baked_inputs = compute_inputs_sha256(work, model, profile, env)
        version_header, build_tag, build_banner = format_build_version_header(
            git_commit, git_dirty, baked_inputs, utc_epoch, utc_iso,
            product=stamp['product'], release_version=stamp['version'],
            display_model=stamp['model'], build_date=build_date)
        (work / 'build_version.h').write_text(version_header)
        log = out / 'build.log'
        with log.open('w') as output:
            proc = subprocess.run(['sh', 'build.sh', '--model', model, *flags, image],
                                  cwd=work, env=env, stdout=output, stderr=subprocess.STDOUT)
        if proc.returncode:
            print(log.read_text()[-8000:])
            linker_log = work / build_dir / 'link.log'
            if linker_log.exists():
                print('\n'.join(linker_log.read_text().splitlines()[-10:]))
            raise SystemExit(proc.returncode)

        dest = out / 'build'
        shutil.copytree(work / build_dir, dest, dirs_exist_ok=True)
        for ext in ('.elf', '.bin'):
            if binary.parent == Path('.'):
                shutil.copyfile(work / binary.with_suffix(ext), dest / ('payload' + ext))
        shutil.copyfile(work / image, out / image)
        checksum = digest(out / image)
        sidecar = (work / image).with_suffix('.BIN.sha256')
        if sidecar.exists() and sidecar.read_text().split()[0] != checksum:
            raise ValueError(f'packaged checksum mismatch for {image}')
        (out / (image + '.sha256')).write_text(f'{checksum}  {image}\n')
        identity = baked_inputs
        if profile in ('n', 'shell'):
            receipt = work / build_dir / 'nand-build-inputs.json'
            if not receipt.exists():
                receipt = work / 'build-shell/nand-build-inputs.json'
                shutil.copyfile(receipt, dest / receipt.name)
            receipt_identity = json.loads(receipt.read_text())['inputs_sha256']
            if receipt_identity != baked_inputs:
                raise ValueError(f'baked inputs_sha256 {baked_inputs} != receipt {receipt_identity}')
            identity = receipt_identity
        size = (out / image).stat().st_size
        caps = dict(PAYLOAD_DEV_EXTRACT=int(args.dev_extract), PAYLOAD_TEXT_SHELL=int(args.text_shell),
                    PAYLOAD_USB_WCID=int(args.wcid),
                    PAYLOAD_FLASH_SCRATCH_TRIAL=int(args.flash_scratch_trial),
                    PAYLOAD_NAND_HISTORY_QUALIFIED=int(args.nand_history_trial), PAYLOAD_NISI_QUALIFIED=0)
        if args.dev_extract and (model, profile) == ('zr', 'n'):
            caps['SAPP_ZR_POWEROFF'] = 1
        if args.pull_perf:
            caps['PAYLOAD_PULL_PERF'] = 1
        if args.pull_service_trial:
            caps['PAYLOAD_PULL_SERVICE_TRIAL'] = 1
        if pull_return_service:
            caps['PAYLOAD_PULL_RETURN_SERVICE'] = 1
        if args.eg_perf:
            caps['PAYLOAD_EG_PERF'] = 1
            caps['PAYLOAD_EG_PROGRAM_BATCH'] = EG_PROGRAM_BYTES[args.eg_perf]
            if b'PERF EG\x00' not in (out/image).read_bytes():
                raise ValueError('missing EG receipt in the packaged image')
        build_meta = dict(git_commit=git_commit, git_dirty=git_dirty,
                          product=stamp['product'], version=stamp['version'],
                          display_model=stamp['model'], build_date=build_date,
                          build_banner=build_banner,
                          build_utc=utc_iso, build_utc_epoch=utc_epoch,
                          build_tag=build_tag, inputs_sha256=identity)
        public_ops, backends, framed_ops = verify_surface(dest/'payload.elf', out/image, args.dev_extract,
                                              args.text_shell, args.nand_history_trial, model, profile,
                                              args.flash_scratch_trial, args.wcid, args.pull_perf,
                                              pull_return_service, args.eg_perf=='unit',
                                              build_meta=build_meta) if app else ([], [], [])
        (out / 'build.json').write_text(json.dumps(dict(
            status='PASS', image=image, model=model, variant=variant, bytes=size, sha256=checksum,
            elf_sha256=digest(dest / 'payload.elf'), inputs_sha256=identity,
            release=True, product=stamp['product'], version=stamp['version'],
            display_model=stamp['model'], build_date=build_date,
            build_banner=build_banner, git_commit=git_commit, git_dirty=git_dirty,
            build_utc=utc_iso, build_utc_epoch=utc_epoch, build_tag=build_tag, live_operations=0,
            build_flags=caps, wire_protocols=(['sap1/1']+(['cdc-text/1'] if args.text_shell else [])) if app else [],
            public_ops=public_ops, framed_ops=framed_ops, policy_sha256=hashlib.sha256(json.dumps([caps,public_ops,framed_ops],sort_keys=True).encode()).hexdigest(),
            patch_mutation_backends=backends, command_surface=('dev' if args.dev_extract else 'client') if app else 'none'
        ), indent=2) + '\n')
        print('Built', image, size, checksum, 'inputs', identity, 'tag', build_tag)


if __name__ == '__main__':
    main()
