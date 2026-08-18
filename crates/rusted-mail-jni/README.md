# rusted-mail-jni

JNI exports for `rusted-mail`. This package contains the Java-facing native
entry points and callback wiring, while protocol and storage behavior remains
in the engine crate.

Applications normally consume these bindings through `rusted-mail-android`.

