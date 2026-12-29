#pragma once

/* The public keys that may sign the update list, each as 182 lower-case hex digits (91 bytes,
 * DER SubjectPublicKeyInfo of a P-256 key). They are not secret. The second one is the spare.
 * An empty text is no key. Without any key a host refuses every list and offers no update. */
#define UPDATE_KEY_1 "3059301306072a8648ce3d020106082a8648ce3d0301070342000463a59f48e94c834fc565d0f6e61ae99aafd7d7e6f3cbb852b8675c1cfc9b267089f95d89cf076fe004f8bb9ccbe95b7ef76c2c85093cd0e72b3feca726b9f8ce"
#define UPDATE_KEY_2 "3059301306072a8648ce3d020106082a8648ce3d030107034200048ca38a15aa5a06c5698cf7cede66dfa9fa5ea8ac749366ba25625335c95948394b69b53f0ca8ca57e7986670279b060be1e47051cde46a42566fb90015830c4a"
