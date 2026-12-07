"""Regression coverage for filenames handed to the card boot reader.

Scheme: SAPP-<MODEL>-<VERSION>.bin is the stamped production image;
unstamped developer builds are SAPP-<MODEL>-g<commit>.bin; further
tokens mark profile/trial/variant builds. Basenames <=60 bytes.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build import card_image_name  # noqa: E402

CLEAN = ('0123456789abcdef0123456789abcdef01234567', False)
DIRTY = ('0123456789abcdef0123456789abcdef01234567', True)
NOGIT = ('', False)
VERSION = (Path(__file__).resolve().parent.parent / 'VERSION').read_text().strip()


class CardImageName(unittest.TestCase):
    def test_stamped_and_unstamped_names(self):
        for m in ('zr', 'z8', 'z6iii', 'zf', 'z5ii', 'z9'):
            self.assertEqual(card_image_name(m, '', '', CLEAN),
                             f'SAPP-{m.upper()}-{VERSION}.bin')
            self.assertEqual(card_image_name(m, '-DEV', '', CLEAN),
                             f'SAPP-{m.upper()}-g01234567.bin')
            self.assertEqual(card_image_name(m, '-DEV', '', DIRTY),
                             f'SAPP-{m.upper()}-g01234567-dirty.bin')
            self.assertEqual(card_image_name(m, '-DEV', '', NOGIT),
                             f'SAPP-{m.upper()}-dev.bin')

    def test_variant_and_option_tokens(self):
        self.assertEqual(card_image_name('zr', '-C2', '', CLEAN), f'SAPP-ZR-{VERSION}-C2.bin')
        self.assertEqual(card_image_name('zr', '-DEV-C2', '', CLEAN), 'SAPP-ZR-g01234567-C2.bin')
        self.assertEqual(card_image_name('zr', '-DEV-PULLPERF', '', CLEAN),
                         'SAPP-ZR-g01234567-PULLPERF.bin')
        self.assertEqual(card_image_name('z9', '-TEXT', '', CLEAN), f'SAPP-Z9-{VERSION}-TEXT.bin')
        self.assertEqual(card_image_name('zr', '-DEV', 'ICACHE', CLEAN),
                         'SAPP-ZR-g01234567-ICACHE.bin')

    def test_long_names_compact_and_fit(self):
        opts = '-DEV-HISTTRIAL-FLASHTRIAL-WCID-PULLPERF'
        n = card_image_name('z8', opts, 'TEST', DIRTY)
        self.assertLessEqual(len(n), 60)
        self.assertEqual(n, 'SAPP-Z8-g01234567-HIST-FLASH-WCID-PULL-TEST-dirty.bin')
        n = card_image_name('zr', '-DEV-HISTTRIAL-FLASHTRIAL-WCID-PULLPERF-POLL-EGUNIT', '', DIRTY)
        self.assertLessEqual(len(n), 60)
        self.assertEqual(n, 'SAPP-ZR-g01234567-HIST-FLASH-WCID-PULL-POLL-EGU-dirty.bin')
        for m in ('zr', 'z8', 'z6iii', 'zf', 'z5ii', 'z9'):
            n = card_image_name(m, '-DEV-HISTTRIAL-FLASHTRIAL-WCID', 'TAG', DIRTY)
            self.assertLessEqual(len(n), 60)
            self.assertTrue(n.startswith('SAPP-') and n.endswith('.bin'))

    def test_distinct_builds_distinct_names(self):
        opts = '-DEV-HISTTRIAL-FLASHTRIAL-WCID'
        cases = [('', 'SEQ30DEV'), ('-PULLPERF', 'SEQ31DEV'), ('-PULLPERF', 'SEQ31BDEV'),
                 ('-EGCONTROL', 'SEQ32NOR'), ('-EGBATCH', 'SEQ32NOR'),
                 ('-PULLPERF-EGCONTROL', 'SEQ32DEV'), ('-PULLPERF-EGBATCH', 'SEQ32DEV')]
        names = {card_image_name('zr', opts + mode, tag, CLEAN) for mode, tag in cases}
        self.assertEqual(len(names), len(cases))
        for name in names:
            self.assertLessEqual(len(name.encode('ascii')), 60)

    def test_limit_and_invalid_tags(self):
        prefix = f'SAPP-ZR-{VERSION}-'
        n = 60 - len(prefix) - len('.bin')
        self.assertEqual(len(card_image_name('zr', '', 'A' * n, CLEAN)), 60)
        with self.assertRaisesRegex(ValueError, 'shorter --name'):
            card_image_name('zr', '', 'A' * (n + 1), CLEAN)
        for bad in ('A B', 'A/B', 'A*B', 'A\x7f'):
            with self.assertRaisesRegex(ValueError, '--name'):
                card_image_name('zr', '', bad, CLEAN)
        for bad in ('-foo', 'foo-', '.foo', 'foo.', 'a..b', 'a--b'):
            with self.assertRaisesRegex(ValueError, 'separator'):
                card_image_name('zr', '', bad, CLEAN)

    def test_reserved_tokens_rejected(self):
        for tok in ('DEV', 'dirty', 'Text', 'HISTTRIAL', 'PULLPERF', 'C2', 'N', 'SHELL'):
            with self.assertRaisesRegex(ValueError, 'collides'):
                card_image_name('zr', '', tok, CLEAN)
        for tok in ('HISTTRIAL-TEXT', 'DEV-TEXT', 'foo-dirty'):
            with self.assertRaisesRegex(ValueError, 'collides'):
                card_image_name('zr', '', tok, CLEAN)
        for ok in ('SEQ30DEV', 'ICACHE', 'DEVTEST'):
            self.assertTrue(card_image_name('zr', '', ok, CLEAN).endswith(f'-{ok}.bin'))


if __name__ == '__main__':
    unittest.main()
