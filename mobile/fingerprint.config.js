// What decides which builds an over-the-air update fits. Version numbers, release notes and build profiles do not
// change the native code, so they are left out; anything else that does gives a new runtime version.
/** @type {import('@expo/fingerprint').Config} */
module.exports = { sourceSkips: ['ExpoConfigVersions', 'ExpoConfigExtraSection', 'EasJson', 'PackageJsonScriptsAll', 'GitIgnore'] };
