use std::borrow::Cow;
use zentinel_modsec::transformations::{
    create_coraza_transformation, create_transformation, Transformation, TransformationPipeline,
};

fn transformed(name: &str, input: &[u8]) -> Vec<u8> {
    create_transformation(name)
        .unwrap()
        .transform_bytes(input)
        .unwrap()
        .into_owned()
}

#[test]
fn decoding_never_replaces_binary_intermediate_bytes() {
    for (name, input, expected) in [
        ("urlDecode", &b"%FF%00+%2B"[..], &b"\xff\0 +"[..]),
        ("urlDecode", b"\xff%41", b"\xffA"),
        ("urlDecodeUni", b"%FF%uFF1C+%2B", b"\xff< +"),
        // A `%uXXXX` escape is its character
        (
            "urlDecodeUni",
            b"%u00e9%u4f60\xff",
            b"\xc3\xa9\xe4\xbd\xa0\xff",
        ),
        ("hexDecode", b"ff0080", b"\xff\0\x80"),
        ("base64Decode", b"/wCA", b"\xff\0\x80"),
        ("base64DecodeExt", b"_wCA", b"\xff\0\x80"),
        ("jsDecode", b"\\xff\\x00\\uFF1C\xff", b"\xff\0<\xff"),
        ("jsDecode", b"\\u00e9\\q\\", b"\xe9q\\"),
        ("cssDecode", b"\\ff \\0 \\ff1c\xff", b"\xff\0<\xff"),
        ("cssDecode", b"\\1f37a\\q", b"\xf0\x9f\x8d\xbaq"),
        ("escapeSeqDecode", b"\\xff\\000\\\"", b"\xff\0\""),
        (
            "escapeSeqDecode",
            b"\\777\\XFF\\uFF1C\\x1\\q",
            b"\xff\xffuFF1Cx1q",
        ),
        ("sqlHexDecode", b"0xff0080", b"\xff\0\x80"),
        ("sqlHexDecode", b"\xff0x414", b"\xffA"),
        (
            "htmlEntityDecode",
            b"\xff&lt;script&gt;\0",
            b"\xff<script>\0",
        ),
        ("utf8ToUnicode", b"a\xff\xc3\xa9", b"a\xff%u00e9"),
    ] {
        assert_eq!(transformed(name, input), expected, "{name}");
    }
}

#[test]
fn encoders_and_digests_read_the_bytes() {
    for (name, input, expected) in [
        ("base64Encode", &b"\xff\0\x80"[..], &b"/wCA"[..]),
        ("hexEncode", b"\xff\0\x80", b"ff0080"),
        ("urlEncode", b"a \xff", b"a+%ff"),
        ("length", b"\xff\0", b"2"),
        ("none", b"\xff\0", b"\xff\0"),
        ("md5", b"hello", b"5d41402abc4b2a76b9719d911017c592"),
        ("md5", b"\xff", b"00594fd4f42ba43fc1ca0427a0576295"),
        ("sha1", b"\xff", b"85e53271e14006f0265921d02d4d736cdc580b0b"),
        (
            "sha256",
            b"\xff",
            b"a8100ae6aa1940d0b663bb31cd466142ebbdbd5187131b92d93818987832eb89",
        ),
    ] {
        assert_eq!(transformed(name, input), expected, "{name}");
    }
    let every_byte: Vec<u8> = (0..=255).collect();
    let encoded = transformed("urlEncode", &every_byte);
    assert!(encoded.ends_with(b"%fd%fe%ff"));
    assert_eq!(transformed("urlDecode", &encoded), every_byte);
    assert_eq!(
        transformed("hexDecode", &transformed("hexEncode", &every_byte)),
        every_byte
    );
    assert_eq!(
        transformed("base64Decode", &transformed("base64Encode", &every_byte)),
        every_byte
    );
}

#[test]
fn binary_input_survives_normalization() {
    for (name, input, expected) in [
        ("lowercase", &b"A\xffZ\xc3\x89"[..], &b"a\xffz\xc3\xa9"[..]),
        ("uppercase", b"a\xffz", b"A\xffZ"),
        ("compressWhitespace", b"a \t\xff  \xc2\xa0b", b"a \xff b"),
        ("removeWhitespace", b" a\t\xff \xa0b ", b"a\xff\xa0b"),
        ("removeNulls", b"\0a\xff\0", b"a\xff"),
        ("replaceNulls", b"\0a\xff\0", b" a\xff "),
        ("trim", b" \t\xff a \n", b"\xff a"),
        ("trimLeft", b" \xff ", b"\xff "),
        ("trimRight", b" \xff ", b" \xff"),
        ("normalizePath", b"/a/./\xff/../b//c", b"/a/b/c"),
        ("normalizePathWin", b"\\a\\\xff\\..\\b", b"/a/b"),
        ("removeComments", b"a/*\xff*/b\xff", b"ab\xff"),
        ("replaceComments", b"a/*\xff*/b\xff", b"a b\xff"),
        ("removeCommentsChar", b"a/*\xff*/--#b", b"a\xffb"),
        ("cmdLine", b"C^M\"D\xff ,; /C  (X)", b"cmd\xff/c(x)"),
    ] {
        assert_eq!(transformed(name, input), expected, "{name}");
    }
    // Nothing to do borrows the value.
    for name in [
        "lowercase",
        "trim",
        "cmdLine",
        "normalizePath",
        "urlDecodeUni",
        "jsDecode",
    ] {
        let transformation = create_transformation(name).unwrap();
        assert!(
            matches!(
                transformation.transform_bytes(b"plain\xffvalue").unwrap(),
                Cow::Borrowed(_)
            ),
            "{name}"
        );
    }
}

/// A transformation that implements only the text method transforms binary
/// input through it: a byte that is not UTF-8 reaches it as its stand-in
/// character and comes back as the byte.
#[test]
fn custom_text_only_transformations_transform_binary_input_unchanged() {
    struct TextOnly;
    impl Transformation for TextOnly {
        fn transform<'a>(&self, value: &'a str) -> Cow<'a, str> {
            Cow::Owned(value.chars().rev().collect())
        }
        fn name(&self) -> &'static str {
            "custom"
        }
    }
    assert_eq!(TextOnly.transform_bytes(b"text").unwrap().as_ref(), b"txet");
    assert_eq!(
        TextOnly.transform_bytes(b"a\xc0\xaf\xff").unwrap().as_ref(),
        b"\xff\xaf\xc0a"
    );
    assert_eq!(TextOnly.transform("\u{f7ff}a"), "a\u{f7ff}");
}

#[test]
fn url_decoders_preserve_the_prefix_before_the_first_escape() {
    let mut prefix = vec![b'q'; 4096];
    prefix[100] = 0xff;
    for (name, suffix, decoded) in [
        ("urlDecode", &b"%2B+%41%"[..], &b"+ A%"[..]),
        ("urlDecodeUni", &b"%u0041+%u0042%2B"[..], &b"A B+"[..]),
        ("urlDecode", &b"%"[..], &b"%"[..]),
    ] {
        let transform = create_transformation(name).unwrap();
        let input = [prefix.as_slice(), suffix].concat();
        let expected = [prefix.as_slice(), decoded].concat();
        let output = transform.transform_bytes(&input).unwrap();
        assert_eq!(output.as_ref(), expected);
        assert_eq!(matches!(output, Cow::Borrowed(_)), input == expected);
    }
}

#[test]
fn a_pipeline_hands_bytes_from_stage_to_stage() {
    let names: Vec<String> = ["urlDecode", "base64Decode", "lowercase", "hexEncode"]
        .map(String::from)
        .to_vec();
    let pipeline = TransformationPipeline::from_names(&names).unwrap();
    // %2FwBB is /wBB, the base64 of ff 00 41.
    assert_eq!(pipeline.apply_bytes(b"%2FwBB").unwrap().as_ref(), b"ff0061");
    assert_eq!(
        pipeline.stages_bytes(b"%2FwBB").unwrap(),
        [&b"%2FwBB"[..], b"/wBB", b"\xff\0A", b"\xff\0a", b"ff0061"]
    );
    let lowercase = TransformationPipeline::from_names(&["lowercase".into()]).unwrap();
    assert!(matches!(
        lowercase.apply_bytes(b"plain\xff").unwrap(),
        Cow::Borrowed(_)
    ));
    assert_eq!(
        lowercase.stages_bytes(b"plain\xff").unwrap(),
        [b"plain\xff"]
    );
    assert_eq!(lowercase.apply("ABC"), "abc");
    assert_eq!(lowercase.apply_bytes(b"ABC").unwrap().as_ref(), b"abc");
}

const TRANSFORMATIONS: [&str; 34] = [
    "urlDecode",
    "urlDecodeUni",
    "base64Decode",
    "base64DecodeExt",
    "hexDecode",
    "htmlEntityDecode",
    "jsDecode",
    "cssDecode",
    "base64Encode",
    "hexEncode",
    "urlEncode",
    "lowercase",
    "uppercase",
    "compressWhitespace",
    "removeWhitespace",
    "removeNulls",
    "replaceNulls",
    "trim",
    "trimLeft",
    "trimRight",
    "normalizePath",
    "normalizePathWin",
    "removeComments",
    "replaceComments",
    "cmdLine",
    "removeCommentsChar",
    "md5",
    "sha1",
    "length",
    "none",
    "sqlHexDecode",
    "utf8ToUnicode",
    "escapeSeqDecode",
    "sha256",
];

/// A fixed sequence of pseudo-random numbers.
struct Sequence(u64);

impl Sequence {
    fn next(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((self.0 >> 33) as usize) % bound
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.next(from.len())]
    }
}

/// The bytes a text result stands for: a stand-in character (U+F780 to
/// U+F7FF) is the byte it was decoded from.
fn request_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        match u32::from(c) {
            n @ 0xF780..=0xF7FF => out.push((n - 0xF700) as u8),
            _ => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out
}

/// On UTF-8 input a byte transformation returns the bytes of the text
/// transformation. Where a decoder decodes a byte that is not UTF-8 by
/// itself, the text holds its stand-in character and the bytes hold the
/// byte.
#[test]
fn byte_and_text_transformations_agree_on_text() {
    let pieces = [
        "\\",
        "\\",
        "x",
        "u",
        "U",
        "0",
        "1",
        "4",
        "7",
        "9",
        "a",
        "f",
        "F",
        "+",
        "%",
        "%",
        "&",
        "#",
        ";",
        "lt",
        "amp",
        "<",
        " ",
        " ",
        "\n",
        "\t",
        "A",
        "Z",
        "z",
        "/",
        "/",
        "*",
        "-",
        ".",
        ".",
        "\"",
        "'",
        "^",
        ",",
        "(",
        "{",
        "}",
        "=",
        "\0",
        "\u{4f60}",
        "\u{20ac}",
        "\u{2003}",
        "\u{1f37a}",
        "\u{130}",
        "\u{c9}",
    ];
    let mut inputs: Vec<String> = [
        "",
        "hello%20world",
        "test%2Fpath",
        "%u0041%uFF21%UFF21",
        "%uFF00%uFF5F",
        "aGVsbG8=",
        "aGVsbG8",
        "_-8=",
        "&lt;script&gt;&#60;&#x3c;&unknown;",
        r"\x3cscript\x3e\u003c",
        r"\41 \42\43",
        "HELLO World",
        "a   b\t\nc",
        " padded ",
        "/a/./b/../c//d",
        r"\a\..\b",
        "a/* c */b/*",
        "1--2#3*/",
        "0x414243 0x4 0x",
        "caf\u{4f60}",
        r"\n\t\101\x41\q\",
        "C^M\"D ,; /C  (X)",
        "+f0a",
        "ff",
    ]
    .map(String::from)
    .to_vec();
    // Whole and broken escapes of every decoder.
    let escapes = [
        "%4", "%41", "%7e", "%u00", "%u0041", "%uFF21", "%u4f60", "%uD800", r"\x4", r"\x41",
        r"\x7", r"A", r"\u00", r"你", r"\uD800", r"\41 ", r"\4f60", r"\101", r"\7", r"\n", r"\\",
        "\\\"", r"\q", "\\", "&lt;", "&lt", "&#60;", "&#x3c;", "&amp;", "&", "0x41", "0x4", "0x",
        "aGVs", "bG8=", "_-8=", "41", "4", "+", " ", "A", "z", "=", "\u{4f60}", "\u{20ac}",
    ];
    let mut sequence = Sequence(7);
    for _ in 0..20_000 {
        let length = sequence.next(10);
        inputs.push((0..length).map(|_| sequence.pick(&pieces)).collect());
        let length = sequence.next(6);
        inputs.push((0..length).map(|_| sequence.pick(&escapes)).collect());
    }
    for name in TRANSFORMATIONS {
        let transformation = create_transformation(name).unwrap();
        for input in &inputs {
            let text = transformation.transform(input);
            let bytes = transformation.transform_bytes(input.as_bytes()).unwrap();
            assert_eq!(
                bytes.as_ref(),
                request_bytes(&text),
                "{name} on {input:?}: text {text:?}"
            );
        }
    }
}

/// No value makes a built-in transformation fail or lose a byte it does not
/// react to.
#[test]
fn every_transformation_accepts_arbitrary_bytes() {
    let pieces: [&[u8]; 16] = [
        b"\xff",
        b"\x80",
        b"\xc3",
        b"\xe4\xbd",
        b"\xf3\xb0\x80\x81",
        b"\xf4\x8f\xbf\xbf",
        b"\\",
        b"%",
        b"x",
        b"4",
        b"f",
        b" ",
        b"/",
        b".",
        b"A",
        b"\xc3\xa9",
    ];
    let mut sequence = Sequence(11);
    for _ in 0..5_000 {
        let length = sequence.next(12);
        let input: Vec<u8> = (0..length)
            .flat_map(|_| sequence.pick(&pieces))
            .copied()
            .collect();
        for name in TRANSFORMATIONS {
            let transformation = create_transformation(name).unwrap();
            let output = transformation.transform_bytes(&input).unwrap();
            if matches!(
                name,
                "lowercase" | "uppercase" | "removeNulls" | "replaceNulls"
            ) {
                assert_eq!(output.len(), input.len(), "{name} on {input:?}");
            }
        }
    }
}

/// What Coraza's decoders, encoders and digests make of the same values.
#[test]
fn coraza_decoders_return_the_bytes_coraza_does() {
    for (name, input, expected) in [
        ("urlDecode", &b"%FF%00+%2B"[..], &b"\xff\0 +"[..]),
        ("urlDecodeUni", &b"%FF%uFF1C+%2B"[..], &b"\xff< +"[..]),
        ("hexDecode", &b"ff0080"[..], &b"\xff\0\x80"[..]),
        ("base64Decode", &b"/wCA"[..], &b"\xff\0\x80"[..]),
        ("base64DecodeExt", &b"_wCA"[..], &b"\xff\0\x80"[..]),
        ("jsDecode", &b"\\xff\\x00\\uFF1C"[..], &b"\xff\0<"[..]),
        (
            "cssDecode",
            &b"\\ff \\00 \\ff1c"[..],
            &b"\xc3\xbf\xef\xbf\xbd<"[..],
        ),
        ("escapeSeqDecode", &b"\\xff\\000\\\""[..], &b"\xff\0\""[..]),
        ("sqlHexDecode", &b"0xff0080"[..], &b"\xff\0\x80"[..]),
        (
            "htmlEntityDecode",
            &b"\xff&lt;script&gt;\0"[..],
            &b"\xff<script>\0"[..],
        ),
        ("lowercase", &b"A\xffZ"[..], &b"a\xffz"[..]),
        ("length", &b"\xff\0"[..], &b"2"[..]),
        ("urlEncode", &b"A z+*.,_-"[..], &b"A+z%2b*%2e%2c%5f%2d"[..]),
    ] {
        assert_eq!(
            create_coraza_transformation(name)
                .unwrap()
                .transform_bytes(input)
                .unwrap()
                .as_ref(),
            expected,
            "{name}"
        );
    }
    assert_eq!(
        create_coraza_transformation("md5")
            .unwrap()
            .transform_bytes(b"hello")
            .unwrap()
            .as_ref(),
        &hex::decode("5d41402abc4b2a76b9719d911017c592").unwrap()
    );
}

/// A pipeline of Coraza's transformations hands the bytes of a decoder or a
/// digest to the next stage, for text as for bytes.
#[test]
fn a_coraza_pipeline_keeps_bytes_between_its_stages() {
    let pipeline = |names: &[&str]| {
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        TransformationPipeline::coraza(&names).unwrap()
    };
    for (names, input, expected) in [
        (&["urlDecode", "hexEncode"][..], "%ff+%41", "ff2041"),
        (
            &["urlDecodeUni", "lowercase", "hexEncode"],
            "%FF%u00C9A",
            "ff6561",
        ),
        (
            &["sha1", "hexEncode"],
            "hello",
            "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
        ),
        (
            &["md5", "base64Encode"],
            "hello",
            "XUFAKrxLKna5cZ2REBfFkg==",
        ),
        (&["base64Decode", "hexEncode"], "/wCA", "ff0080"),
        (
            &["lowercase", "urlDecode", "none", "uppercase"],
            "%ffa",
            "%FFA",
        ),
        (&["lowercase", "jsDecode"], r"A\U0041\u0041", "aAA"),
        (&["urlDecodeUni", "compressWhitespace"], "a%20%09b", "a b"),
        (&["trim", "lowercase"], " ABC ", "abc"),
    ] {
        let pipeline = pipeline(names);
        assert_eq!(pipeline.apply(input), expected, "{names:?}");
        assert_eq!(
            pipeline.apply_bytes(input.as_bytes()).unwrap().as_ref(),
            expected.as_bytes(),
            "{names:?}"
        );
    }
    // As text, a byte of the result that is not UTF-8 is its stand-in.
    let decode = pipeline(&["urlDecode", "lowercase"]);
    assert_eq!(decode.apply("A%ffB"), "a\u{f7ff}b");
    assert_eq!(decode.apply_bytes(b"A%ffB").unwrap().as_ref(), b"a\xffb");
    assert!(matches!(decode.apply("plain"), Cow::Borrowed(_)));
    // The default pipeline reads text between its stages.
    let names: Vec<String> = ["sha1", "hexEncode"].map(String::from).to_vec();
    assert_eq!(
        TransformationPipeline::from_names(&names)
            .unwrap()
            .apply("hello")
            .len(),
        80
    );
}

#[test]
fn url_encode_uses_form_encoding_on_text_and_original_bytes() {
    let encode = create_transformation("urlEncode").unwrap();
    let decode = create_transformation("urlDecode").unwrap();
    for (input, encoded) in [
        ("A z+*.,_-", "A+z%2b*%2e%2c%5f%2d"),
        ("café", "caf%c3%a9"),
        ("", ""),
    ] {
        assert_eq!(encode.transform(input), encoded);
        assert_eq!(
            encode.transform_bytes(input.as_bytes()).unwrap().as_ref(),
            encoded.as_bytes()
        );
        assert_eq!(decode.transform(encoded), input);
    }
    assert!(matches!(encode.transform("Az09*"), Cow::Borrowed(_)));
}
