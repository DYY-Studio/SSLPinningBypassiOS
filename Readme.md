# SSLPinningBypass-iOS
Simply translate [objection](https://github.com/sensepost/objection)'s [SSL Pinning Bypass script](https://github.com/sensepost/objection/blob/master/agent/src/ios/pinning.ts) to a non-jailbreak tweak.

# Usage
Simply add the tweak to your app.
* LiveContainer
  * Move to `Tweak` tab
  * Create a new folder or just simply put it in the root
  * Add the dylib
  * Change app tweak folder to the one we created above
  * Start apps with JIT
* Sideloadly
  * Add the dylib and ElleKit to the IPA
  * Install
  * Start apps with JIT
* TrollFools (Untested)

# Why JIT
We need break memory R^X protection to use MSHookFunction (Inline Hook).

You can bypass the protection by following methods:
* iOS 26+
  * Add modified [Dobby](https://github.com/DYY-Studio/Dobby/tree/darwin_jit_only)
  * Enable JIT for target app with [StikDebug](https://github.com/StephenDev0/StikDebug), and [Geode.js](https://github.com/StephenDev0/StikDebug/blob/main/StikJIT/Scripts/Geode.js)
  * (Current code may not work with this situation)
* iOS 14+
  * Enable JIT for target app

# Environment
Theos

# License
MIT

# Thanks
* [objection](https://github.com/sensepost/objection)