"""Regression coverage for filenames handed to the ZR CF boot reader."""
import unittest
from build import card_image_name


class CardImageName(unittest.TestCase):
    def test_existing_short_names_and_other_models(self):
        self.assertEqual(card_image_name('zr', 'MILESTONE-N', '', 'BOOTOBS'),
                         'SAPPLED-ZR-MILESTONE-N-BOOTOBS.BIN')
        self.assertEqual(card_image_name('zf', 'MILESTONE-N', '-DEV-HISTTRIAL-FRAMED', ''),
                         'SAPPLED-ZF-MILESTONE-N-DEV-HISTTRIAL-FRAMED.BIN')
        self.assertEqual(card_image_name('z5ii', 'MILESTONE-N', '-DEV-HISTTRIAL-FRAMED', ''),
                         'SAPPLED-Z5II-MILESTONE-N-DEV-HISTTRIAL-FRAMED.BIN')
        self.assertEqual(card_image_name('z9', 'MILESTONE-N', '-DEV-HISTTRIAL-FRAMED', ''),
                         'SAPPLED-Z9-MILESTONE-N-DEV-HISTTRIAL-FRAMED.BIN')
        opts = '-DEV-HISTTRIAL-FLASHTRIAL-FRAMED-WCID-PULLPERF'
        self.assertEqual(card_image_name('z8', 'MILESTONE-N', opts, 'TEST'),
                         'SAPPLED-Z8-N-DEV-HIST-FLASH-FRM-WCID-PULL-TEST.BIN')
        for m in ('zr', 'z8', 'z6iii', 'zf', 'z5ii', 'z9'):
            n = card_image_name(m, 'MILESTONE-N', '-DEV-HISTTRIAL-FRAMED-WCID', 'TAG')
            self.assertLessEqual(len(n), 60)

    def test_shipped_profiles_fit_and_keep_their_identity(self):
        opts = '-DEV-HISTTRIAL-FLASHTRIAL-FRAMED-WCID'
        cases = [('', 'SEQ30DEV'), ('-PULLPERF', 'SEQ31DEV'), ('-PULLPERF', 'SEQ31BDEV'),
                 ('-EGCONTROL', 'SEQ32NOR'), ('-EGBATCH', 'SEQ32NOR'),
                 ('-PULLPERF-EGCONTROL', 'SEQ32DEV'), ('-PULLPERF-EGBATCH', 'SEQ32DEV')]
        names = {card_image_name('zr', 'MILESTONE-N', opts + mode, tag) for mode, tag in cases}
        self.assertEqual(len(names), len(cases))
        for name in names:
            self.assertLessEqual(3 + len(name.encode('ascii')) + 1, 64)
            self.assertTrue(name.startswith('SAPPLED-ZR-N-') and name.endswith('.BIN'))
        self.assertIn('SAPPLED-ZR-N-DEV-HIST-FLASH-FRM-WCID-EGCTL-SEQ32NOR.BIN', names)
        self.assertIn('SAPPLED-ZR-N-DEV-HIST-FLASH-FRM-WCID-EGB-SEQ32NOR.BIN', names)

    def test_limit_and_invalid_tags(self):
        prefix = 'SAPPLED-ZR-N-'
        n = 60 - len(prefix) - len('.BIN')
        self.assertEqual(len(card_image_name('zr', 'MILESTONE-N', '', 'A' * n)), 60)
        with self.assertRaisesRegex(ValueError, 'shorter --name'):
            card_image_name('zr', 'MILESTONE-N', '', 'A' * (n + 1))
        for tag in ('a/b', 'a\\b', 'a\n', 'é'):
            with self.assertRaisesRegex(ValueError, 'ASCII'):
                card_image_name('zr', 'MILESTONE-N', '', tag)


if __name__ == '__main__':
    unittest.main()
