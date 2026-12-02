# Test data

What independent implementations wrote and read — FFmpeg, aiortc, Pion,
webrtc-rs, and the C code of RFC 3550 Appendix A — and how each was taken.
Each directory has a README with the programs and commands that produced its
files, so that they can be taken again.

The data was taken for the tests of the first implementation of this
repository (the tag `first-implementation`). The tests, functions, and fuzz
targets that the READMEs name are those of that implementation, and are no
longer in the tree. The bytes do not depend on it: they come from the
implementations above, and stay the reference for what the code reads and
writes. The programs that used that implementation's API, and the records of
what it wrote, were removed; they are kept under the tag.
