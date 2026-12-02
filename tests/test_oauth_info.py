"""Re-signing must preserve the original external authorization callback routes."""
import copy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'bereal_resign_oauth_info', Path(__file__).parents[1] / 'scripts/bereal-resign.py')
signer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(signer)

ORIGINAL = 'AlexisBarreyat.BeReal'
SIGNED = 'com.ayato.bereal493'
MAPPINGS = {ORIGINAL: SIGNED, ORIGINAL + '.Widgets': SIGNED + '.Widgets'}


class OAuthInfoTest(unittest.TestCase):
    def test_original_callback_scheme_survives_nested_url_types(self):
        original = {'CFBundleIdentifier': SIGNED,
                    'CFBundleURLTypes': [{'CFBundleTypeRole': 'Editor',
                                          'CFBundleURLSchemes': [ORIGINAL]}]}
        actual = signer.remap_containing_app_references(original, MAPPINGS)
        self.assertEqual(actual['CFBundleURLTypes'][0]['CFBundleURLSchemes'], [ORIGINAL])
        self.assertEqual(actual['CFBundleIdentifier'], SIGNED)

    def test_other_provider_routes_and_query_schemes_stay_exact(self):
        original = {'CFBundleURLTypes': [
            {'CFBundleURLName': 'Client', 'CFBundleURLSchemes': ['com.googleusercontent.apps.example']},
            {'CFBundleURLName': 'firebase', 'CFBundleURLSchemes': ['alexisbarreyat.page.link']},
            {'CFBundleURLName': 'BeReal', 'CFBundleURLSchemes': ['bere.al', 'bereal']},
            {'CFBundleURLName': ORIGINAL, 'CFBundleURLSchemes': ['amzn-' + ORIGINAL]},
        ], 'LSApplicationQueriesSchemes': ['spotify', ORIGINAL],
            'SCSDKRedirectUrl': 'https://bere.al', 'UnrelatedCallback': ORIGINAL}
        self.assertEqual(signer.remap_containing_app_references(original, MAPPINGS), original)

    def test_containing_app_fields_remap_wherever_nested(self):
        original = {'NSExtension': {'NSExtensionAttributes': {
            'WKAppBundleIdentifier': ORIGINAL,
            'Array': [{'WKCompanionAppBundleIdentifier': ORIGINAL},
                      {'Nested': {'WKAppBundleIdentifier': ORIGINAL + '.Widgets'}}]}}}
        actual = signer.remap_containing_app_references(original, MAPPINGS)
        attributes = actual['NSExtension']['NSExtensionAttributes']
        self.assertEqual(attributes['WKAppBundleIdentifier'], SIGNED)
        self.assertEqual(attributes['Array'][0]['WKCompanionAppBundleIdentifier'], SIGNED)
        self.assertEqual(attributes['Array'][1]['Nested']['WKAppBundleIdentifier'], SIGNED + '.Widgets')

    def test_matching_array_strings_and_other_fields_are_not_app_references(self):
        original = [ORIGINAL, [ORIGINAL + '.Widgets'], {'Other': ORIGINAL},
                    {'WKAppBundleIdentifier': 'unrelated.bundle',
                     'WKCompanionAppBundleIdentifier': 7}, b'plist-data', True]
        self.assertEqual(signer.remap_containing_app_references(original, MAPPINGS), original)

    def test_input_and_mappings_are_not_mutated(self):
        original = {'CFBundleURLTypes': [{'CFBundleURLSchemes': [ORIGINAL]}],
                    'Nested': [{'WKAppBundleIdentifier': ORIGINAL}]}
        before = copy.deepcopy(original)
        mappings = MAPPINGS.copy()
        actual = signer.remap_containing_app_references(original, mappings)
        self.assertEqual(original, before)
        self.assertEqual(mappings, MAPPINGS)
        self.assertIsNot(actual, original)
        self.assertIsNot(actual['Nested'], original['Nested'])


if __name__ == '__main__':
    unittest.main()
