# Third-party npm packages in the Yacd-meta bundle

The prebuilt Yacd-meta dashboard (assets/index-*.js, chart-lib-*.js, sw.js and
the roboto-mono font) is minified with its npm dependencies compiled in and
their license comments stripped. This file restores their notices.

Provenance: generated offline from MetaCubeX/Yacd-meta at source commit
f5c9009b2bb3af536be6f6c0cf9e91d96c95210c. Package set = every package imported
by src/ (package.json `dependencies`, plus the `devDependencies` that Vite
bundles: react, react-dom, chart.js, date-fns, framer-motion, i18next*, immer,
react-i18next, react-icons, react-router-dom, reselect, @fontsource/roboto-mono,
workbox-*) and their transitive runtime dependencies resolved from bun.lock.
Types, tooling and typescript packages are excluded. Each tarball was fetched
from registry.npmjs.org, verified against its bun.lock sha512, and read
without running any install scripts; copyright lines and license texts are
copied from each package's LICENSE file (package.json `author` where the
package ships none). Versions are the bun.lock versions.

Licenses found: MIT (90 packages), ISC (idb), 0BSD (tslib), OFL-1.1
(@fontsource/roboto-mono font files).

## MIT

Each package below is licensed under the MIT License, with the copyright line(s)
given; the license text follows the list.

- Copyright (c) 2014-present Sebastian McKenzie and other contributors: @babel/runtime 7.29.14
- Copyright (c) 2021, Claudéric Demers: @dnd-kit/accessibility 3.1.1, @dnd-kit/core 6.3.1, @dnd-kit/sortable 10.0.0, @dnd-kit/utilities 3.2.2
- Copyright (c) 2021-present Floating UI contributors: @floating-ui/core 1.8.0, @floating-ui/dom 1.8.0, @floating-ui/react-dom 2.1.9, @floating-ui/utils 0.2.12
- Copyright (c) 2018-2024 Jukka Kurkela: @kurkle/color 0.3.4
- Copyright (c) 2022 WorkOS: @radix-ui/primitive 1.2.0, @radix-ui/react-arrow 1.1.17, @radix-ui/react-collection 1.2.0, @radix-ui/react-compose-refs 1.1.5, @radix-ui/react-context 1.3.0, @radix-ui/react-dialog 1.3.1, @radix-ui/react-direction 1.2.0, @radix-ui/react-dismissable-layer 1.2.1, @radix-ui/react-focus-guards 1.2.0, @radix-ui/react-focus-scope 1.3.1, @radix-ui/react-id 1.1.4, @radix-ui/react-popper 1.4.0, @radix-ui/react-portal 1.2.0, @radix-ui/react-presence 1.1.11, @radix-ui/react-primitive 2.2.0, @radix-ui/react-roving-focus 1.2.1, @radix-ui/react-slot 1.5.0, @radix-ui/react-switch 1.4.1, @radix-ui/react-tabs 1.2.1, @radix-ui/react-tooltip 1.4.1, @radix-ui/react-use-callback-ref 1.1.5, @radix-ui/react-use-controllable-state 1.3.0, @radix-ui/react-use-effect-event 0.0.5, @radix-ui/react-use-is-hydrated 0.1.3, @radix-ui/react-use-layout-effect 1.1.4, @radix-ui/react-use-rect 1.1.4, @radix-ui/react-use-size 1.1.5, @radix-ui/react-visually-hidden 1.2.13, @radix-ui/rect 1.1.3
- Copyright (c) 2021-present Tanner Linsley: @tanstack/query-core 5.107.1, @tanstack/react-query 5.107.1
- Copyright (c) 2017 Anton Korzunov: aria-hidden 1.2.6, react-remove-scroll 2.7.2, react-style-singleton 2.2.3, use-callback-ref 1.3.3, use-sidecar 1.1.3
- Copyright (c) 2014-2024 Chart.js Contributors: chart.js 4.6.1
- Copyright (c) 2019 Chart.js Contributors: chartjs-adapter-date-fns 3.0.0
- Copyright (c) Luke Edwards <luke.edwards05@gmail.com> (lukeed.com): clsx 2.1.1
- Copyright (c) 2012-2014 Roman Shtylman <shtylman@gmail.com> / Copyright (c) 2015 Douglas Christopher Wilson <doug@somethingdoug.com>: cookie 1.1.1
- Copyright (c) 2021 Sasha Koss and Lesha Koss https://kossnocorp.mit-license.org: date-fns 4.4.0
- Copyright (c) 2017 Ilya Kantor: detect-node-es 1.1.0
- Copyright (c) 2017 Evgeny Poberezkin: fast-deep-equal 3.1.3
- Copyright (c) 2018 Framer B.V.: framer-motion 14.12.0
- Copyright (c) 2020 Anton Korzunov: get-nonce 1.0.1
- Copyright (c) 2025 Henrik Joreteg <henrik@joreteg.com> / Copyright (c) 2026-present i18next (https://github.com/i18next): html-parse-stringify 4.0.1
- Copyright (c) 2011-present i18next: i18next 27.1.1
- Copyright (c) 2015-present i18next: i18next-browser-languagedetector 8.3.0, react-i18next 18.0.1
- Copyright (c) 2020-present i18next: i18next-http-backend 4.0.10
- Copyright (c) 2017 Michel Weststrate: immer 11.2.10
- Copyright (c) 2013-present, Facebook, Inc.: invariant 2.2.4, prop-types 15.8.1
- Copyright (c) 2020 Poimandres: jotai 3.0.2
- Copyright (c) 2014, 2015, 2016, 2017, 2018 Simon Lydell: js-tokens 4.0.0
- Copyright OpenJS Foundation and other contributors <https://openjsf.org/>; based on Underscore.js, copyright Jeremy Ashkenas, DocumentCloud and Investigative Reporters & Editors: lodash-es 4.18.1
- Copyright (c) 2015 Andres Suarez <zertosh@gmail.com>: loose-envify 1.4.0
- Copyright (c) Sindre Sorhus <sindresorhus@gmail.com> (https://sindresorhus.com) / Copyright (c) Jonathan Neal / Copyright (c) Nicolas Gallagher: modern-normalize 3.0.1
- Copyright (c) 2024 [Motion](https://motion.dev) B.V.: motion-dom 14.12.0, motion-utils 14.7.0
- Copyright (c) Sindre Sorhus <sindresorhus@gmail.com> (sindresorhus.com): object-assign 4.1.1
- Copyright 2020 Jeremy Ayerst / Copyright (c) 2017 Jeremy Ayerst: react-chartjs-2 5.3.1
- Copyright (c) Meta Platforms, Inc. and affiliates.: react-dom 19.3.1, react 19.3.1, scheduler 0.28.0
- Copyright (c) 2017 Carmelo Pullara: react-feather 2.0.10
- Copyright 2018 kamijin_fanta <kamijin@live.jp>: react-icons 5.7.0
- Copyright (c) Facebook, Inc. and its affiliates.: react-is 16.13.1
- Copyright (c) Anton Korzunov (package.json author; the package ships no license file): react-remove-scroll-bar 2.3.8
- Copyright (c) React Training LLC 2015-2019 / Copyright (c) Remix Software Inc. 2020-2021 / Copyright (c) Shopify Inc. 2022-2023: react-router-dom 7.18.5, react-router 7.18.5
- Copyright (c) 2018 Brian Vaughn: react-window 2.5.3
- Copyright (c) 2015-2018 Reselect Contributors: reselect 5.3.0
- Copyright (c) 2015 Nathan Friedly <nathan@nfriedly.com> (http://nfriedly.com/): set-cookie-parser 2.7.3
- Copyright (c) Paul Henschel (pmndrs) (package.json author; the package ships no license file): use-asset 1.0.4
- Copyright 2018 Google LLC: workbox-core 7.4.1, workbox-expiration 7.4.1, workbox-precaching 7.4.1, workbox-routing 7.4.1, workbox-strategies 7.4.1

MIT License text:

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## ISC (idb 7.1.1)

ISC License (ISC)
Copyright (c) 2016, Jake Archibald <jaffathecake@gmail.com>

Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

## 0BSD (tslib 2.9.1)

Copyright (c) Microsoft Corporation.

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR
OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
PERFORMANCE OF THIS SOFTWARE.

## SIL Open Font License 1.1 (@fontsource/roboto-mono 5.3.0, Roboto Mono latin-400 woff/woff2)

Copyright 2015 The Roboto Mono Project Authors (https://github.com/googlefonts/robotomono) RobotoMono-Italic[wght].ttf: Copyright 2015 The Roboto Mono Project Authors (https://github.com/googlefonts/robotomono)

This Font Software is licensed under the SIL Open Font License, Version 1.1.
This license is copied below, and is also available with a FAQ at:
http://scripts.sil.org/OFL


-----------------------------------------------------------
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded,
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION & CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the corresponding
Copyright Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to promote, endorse or advertise any
Modified Version, except to acknowledge the contribution(s) of the
Copyright Holder(s) and the Author(s) or with their explicit written
permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
OTHER DEALINGS IN THE FONT SOFTWARE.

## Extra notice: lodash-es 4.18.1

lodash-es's LICENSE adds: sample code in its documentation is waived via CC0, and files under its node_modules/vendor directories carry their own licenses (not part of the bundle). Based on Underscore.js (MIT).

