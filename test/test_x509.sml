(* test_x509.sml -- X.509 certificate parsing and verification suite.

   Anchored on real certificates committed under test/fixtures/:
     - an OpenSSL-generated RSA-2048 chain (root -> intermediate -> leaf), with a
       PKCS#1 v1.5 leaf and a separate RSASSA-PSS leaf;
     - a self-signed P-256 cert (parses; ECDSA verification is out of scope);
     - the production ISRG Root X1 (RSA-4096, self-signed).

   The suite checks field extraction (subject/issuer CN, serial, validity, SAN,
   basicConstraints, keyUsage/extKeyUsage), RSA signature verification against
   the real issuer keys (PKCS#1 v1.5 and PSS), rejection of tampered tbs and
   tampered signatures, rejection of an expired cert via an injected "now", and
   full chain path validation. *)

structure X509Tests =
struct
  open Harness
  open Fixtures

  fun one pem = case X509.parsePem pem of
                  (c :: _) => c
                | [] => raise Fail "no certificate in PEM"

  val root  = one rootPem
  val inter = one intermediatePem
  val leaf  = one leafPem
  val pss   = one leafPssPem
  val ec    = one ecPem
  val isrg  = one isrgRootX1Pem

  fun cnOf c = case X509.commonName (X509.subject c) of SOME s => s | NONE => "<none>"
  fun icnOf c = case X509.commonName (X509.issuer c) of SOME s => s | NONE => "<none>"

  (* flip the last byte of a string (corrupts the trailing signature byte) *)
  fun flipLast s =
    let val n = String.size s
        val b = Char.ord (String.sub (s, n - 1))
    in String.substring (s, 0, n - 1) ^ String.str (Char.chr (b mod 255 + 1)) end

  (* flip the first byte of the first occurrence of [pat] in [s] *)
  fun flipAt (s, pat) =
    let
      val n = String.size s and m = String.size pat
      fun find i =
        if i + m > n then raise Fail ("pattern not found: " ^ pat)
        else if String.substring (s, i, m) = pat then i
        else find (i + 1)
      val i = find 0
      val b = Char.ord (String.sub (s, i))
    in String.substring (s, 0, i) ^ String.str (Char.chr (b mod 255 + 1))
       ^ String.extract (s, i + 1, NONE) end

  fun derOf pem = #der (hd (Pem.decode pem))

  fun suiteParseFields () =
    ( section "field parsing (RSA chain)"
    ; checkString "root subject CN"       ("sjqtentacles Test Root CA", cnOf root)
    ; checkString "root issuer CN (self)" ("sjqtentacles Test Root CA", icnOf root)
    ; checkString "intermediate subject CN" ("sjqtentacles Test Intermediate CA", cnOf inter)
    ; checkString "intermediate issuer CN"   ("sjqtentacles Test Root CA", icnOf inter)
    ; checkString "leaf subject CN"  ("test.sjqtentacles.example", cnOf leaf)
    ; checkString "leaf issuer CN"   ("sjqtentacles Test Intermediate CA", icnOf leaf)
    ; checkInt    "leaf is X.509 v3" (2, X509.version leaf)
    ; checkString "leaf serial (hex)" ("1337b3ac7ef2e8094d8ec39bc0da3bd42774f645", X509.serialHex leaf)
    ; checkString "intermediate serial (hex)" ("57fda5642ba98c206a5f1d2eb8e38ec13c3a9eb9", X509.serialHex inter)
    ; checkString "root serial (hex)" ("3aba8eecb687779a8542ca14f486a013ac77709d", X509.serialHex root) )

  fun suiteValidity () =
    let val v = X509.validity leaf
    in
      section "validity dates";
      checkString "leaf notBefore" ("2026-06-22T00:45:17Z", X509.timeToString (#notBefore v));
      checkString "leaf notAfter"  ("2028-09-24T00:45:17Z", X509.timeToString (#notAfter v));
      checkString "ISRG notBefore" ("2015-06-04T11:04:38Z", X509.timeToString (X509.notBefore isrg));
      checkString "ISRG notAfter"  ("2035-06-04T11:04:38Z", X509.timeToString (X509.notAfter isrg))
    end

  fun suiteExtensions () =
    ( section "v3 extensions"
    ; checkBool "leaf is not a CA"       (false, X509.isCA leaf)
    ; checkBool "intermediate is a CA"   (true,  X509.isCA inter)
    ; checkBool "root is a CA"           (true,  X509.isCA root)
    ; (case X509.basicConstraints inter of
         SOME {ca, pathLen} =>
           ( checkBool "intermediate BC ca" (true, ca)
           ; checkBool "intermediate BC pathLen=0" (true, pathLen = SOME 0) )
       | NONE => check "intermediate has basicConstraints" false)
    ; checkStringList "leaf SAN dnsNames"
        (["test.sjqtentacles.example", "www.sjqtentacles.example"], X509.dnsNames leaf)
    ; check "leaf keyUsage has digitalSignature"
        (List.exists (fn s => s = "digitalSignature") (X509.keyUsage leaf))
    ; check "leaf keyUsage has keyEncipherment"
        (List.exists (fn s => s = "keyEncipherment") (X509.keyUsage leaf))
    ; checkStringList "leaf extKeyUsage" (["serverAuth", "clientAuth"], X509.extKeyUsage leaf)
    ; check "leaf has subjectKeyId"   (Option.isSome (X509.subjectKeyId leaf))
    ; check "leaf has authorityKeyId" (Option.isSome (X509.authorityKeyId leaf)) )

  fun suiteAlgAndKey () =
    ( section "algorithms & public keys"
    ; check "leaf sigAlg is sha256WithRSA" (X509.signatureAlg leaf = X509.Sha256WithRsa)
    ; check "pss sigAlg is RSASSA-PSS/sha256/salt32"
        (X509.signatureAlg pss = X509.RsaPss { hash = Rsa.SHA256, saltLen = 32 })
    ; check "leaf publicKeyAlg is RSA" (X509.publicKeyAlg leaf = X509.RsaKey)
    ; check "leaf has an RSA public key" (Option.isSome (X509.rsaPublicKey leaf))
    ; check "ISRG publicKeyAlg is RSA"  (X509.publicKeyAlg isrg = X509.RsaKey)
    ; check "EC cert publicKeyAlg is EC"
        (case X509.publicKeyAlg ec of X509.EcKey _ => true | _ => false)
    ; check "EC cert sigAlg is ecdsa-with-SHA256" (X509.signatureAlg ec = X509.EcdsaWithSha256)
    ; check "EC cert has no RSA public key" (not (Option.isSome (X509.rsaPublicKey ec))) )

  fun suiteVerify () =
    ( section "RSA signature verification (real issuer keys)"
    ; check "leaf verifies against intermediate"
        (X509.verifySignature { cert = leaf, issuer = inter } = X509.Verified)
    ; check "intermediate verifies against root"
        (X509.verifySignature { cert = inter, issuer = root } = X509.Verified)
    ; check "root self-signed verifies"
        (X509.verifySelfSigned root = X509.Verified)
    ; check "ISRG Root X1 self-signed verifies (real RSA-4096)"
        (X509.verifySelfSigned isrg = X509.Verified)
    ; check "PSS leaf verifies against intermediate"
        (X509.verifySignature { cert = pss, issuer = inter } = X509.Verified)
    ; check "leaf does NOT verify against the wrong issuer (root)"
        (X509.verifySignature { cert = leaf, issuer = root } = X509.Failed)
    ; check "EC self-signed verification is unsupported"
        (case X509.verifySelfSigned ec of X509.Unsupported _ => true | _ => false) )

  fun suiteTamper () =
    let
      val tamperedSig = X509.parse (flipLast (derOf leafPem))
      val tamperedTbs = X509.parse (flipAt (derOf leafPem, "test.sjqtentacles.example"))
    in
      section "tamper rejection";
      check "tampered signature is rejected"
        (X509.verifySignature { cert = tamperedSig, issuer = inter } = X509.Failed);
      check "tampered tbsCertificate is rejected"
        (X509.verifySignature { cert = tamperedTbs, issuer = inter } = X509.Failed);
      (* the tbs tamper actually changed the subject CN that was parsed *)
      check "tampered tbs really changed the parsed subject"
        (cnOf tamperedTbs <> "test.sjqtentacles.example")
    end

  (* injected "current time" instants *)
  val tValid   = { year = 2027, month = 1,  day = 1, hour = 0, minute = 0, second = 0 }
  val tExpired = { year = 3000, month = 1,  day = 1, hour = 0, minute = 0, second = 0 }
  val tTooEarly= { year = 2000, month = 1,  day = 1, hour = 0, minute = 0, second = 0 }

  fun suiteChain () =
    ( section "path / chain validation"
    ; check "full chain validates at a valid time"
        (X509.verifyChain { cert = leaf, intermediates = [inter]
                          , roots = [root], time = tValid } = X509.ChainOk)
    ; check "PSS leaf chain validates"
        (X509.verifyChain { cert = pss, intermediates = [inter]
                          , roots = [root], time = tValid } = X509.ChainOk)
    ; check "expired leaf (now past notAfter) is rejected"
        (case X509.verifyChain { cert = leaf, intermediates = [inter]
                               , roots = [root], time = tExpired } of
           X509.ChainError _ => true | _ => false)
    ; check "not-yet-valid leaf (now before notBefore) is rejected"
        (case X509.verifyChain { cert = leaf, intermediates = [inter]
                               , roots = [root], time = tTooEarly } of
           X509.ChainError _ => true | _ => false)
    ; check "chain without a trusted root is rejected"
        (case X509.verifyChain { cert = leaf, intermediates = [inter]
                               , roots = [], time = tValid } of
           X509.ChainError _ => true | _ => false)
    ; check "chain missing its intermediate is rejected"
        (case X509.verifyChain { cert = leaf, intermediates = []
                               , roots = [root], time = tValid } of
           X509.ChainError _ => true | _ => false)
    ; check "self-signed root validates as its own chain"
        (X509.verifyChain { cert = root, intermediates = []
                          , roots = [root], time = tValid } = X509.ChainOk) )

  (* ---- malformed and boundary DER ---- *)

  fun str n = String.str (Char.chr n)
  fun bytes ns = String.concat (List.map str ns)
  fun setByte (s, i, b) =
    String.substring (s, 0, i) ^ str b ^ String.extract (s, i + 1, NONE)

  (* one DER element (contents under 65536 octets) *)
  fun tlv (tag, body) =
    let val n = String.size body
    in str tag
       ^ (if n < 128 then str n
          else if n < 256 then bytes [0x81, n]
          else bytes [0x82, n div 256, n mod 256])
       ^ body
    end
  fun sq parts = tlv (0x30, String.concat parts)

  val oidSha1   = tlv (6, bytes [0x2B, 0x0E, 0x03, 0x02, 0x1A])
  fun oidSha2 n = tlv (6, bytes [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, n])
  fun oidPkcs1 n = tlv (6, bytes [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, n])
  val sha256Rsa = sq [oidPkcs1 11, tlv (5, "")]

  (* the smallest certificate the parser accepts, with a given
     AlgorithmIdentifier, notBefore element and SPKI algorithm OID *)
  fun mini (alg, notBefore, keyOid) =
    sq [ sq [ tlv (2, str 1), alg, sq []
            , sq [notBefore, tlv (24, "21261231235959Z")]
            , sq [], sq [sq [keyOid], tlv (3, str 0)] ]
       , alg, tlv (3, str 0) ]

  fun rejects der =
    (ignore (X509.parse der); false) handle X509.X509 _ => true | _ => false

  fun suiteTimeForms () =
    let
      fun cert (tag, text) = mini (sha256Rsa, tlv (tag, text), oidPkcs1 1)
      fun reads (tag, text) =
        X509.timeToString (X509.notBefore (X509.parse (cert (tag, text))))
      fun bad name (tag, text) = check name (rejects (cert (tag, text)))
    in
      section "time forms and ranges";
      checkString "UTCTime 49 is 2049" ("2049-12-31T23:59:59Z", reads (23, "491231235959Z"));
      checkString "UTCTime 50 is 1950" ("1950-01-01T00:00:00Z", reads (23, "500101000000Z"));
      checkString "UTCTime 29 February 2024" ("2024-02-29T00:00:00Z", reads (23, "240229000000Z"));
      checkString "GeneralizedTime 29 February 2000"
        ("2000-02-29T12:34:56Z", reads (24, "20000229123456Z"));
      bad "empty time" (23, "");
      bad "month 13, day 45" (23, "2613450045xyZ");
      bad "zone offset instead of Z" (23, "260622004517+0100");
      bad "UTCTime without Z" (23, "260622004517");
      bad "UTCTime without seconds" (23, "2606220045Z");
      bad "UTCTime with trailing bytes" (23, "260622004517ZZ");
      bad "non-digit" (23, "26062200451:Z");
      bad "month 0" (23, "260022004517Z");
      bad "month 13" (23, "261322004517Z");
      bad "day 0" (23, "260600004517Z");
      bad "31 June" (23, "260631004517Z");
      bad "29 February 2023" (23, "230229000000Z");
      bad "29 February 2100" (24, "21000229000000Z");
      bad "hour 24" (23, "260622240000Z");
      bad "minute 60" (23, "260622006000Z");
      bad "second 60" (23, "260622000060Z");
      bad "fractional seconds" (24, "20260622004517.5Z");
      bad "UTCTime text under the GeneralizedTime tag" (24, "260622004517Z");
      check "leaf.crt with the notBefore length set to 0"
        (rejects (setByte (derOf leafPem, 135, 0)))
    end

  fun suiteDerBounds () =
    let
      val t = tlv (23, "260622004517Z")
      fun keyed arcs = mini (sha256Rsa, t, tlv (6, bytes arcs))
      fun keyArcs arcs =
        case X509.publicKeyAlg (X509.parse (keyed arcs)) of
          X509.UnknownKeyAlg oid => oid
        | _ => []
      val leafDer = derOf leafPem
      (* the extensions SEQUENCE header, 0x30 0x81 189 *)
      val extHdr = bytes [0x30, 0x81, 189]
      fun find i = if String.substring (leafDer, i, 3) = extHdr then i else find (i + 1)
    in
      section "DER bounds";
      check "length 80 00 00 00 (over 31 bits)"
        (rejects (bytes [0x30, 0x84, 0x80, 0, 0, 0, 0xFF]));
      check "length ff ff ff ff" (rejects (bytes [0x30, 0x84, 255, 255, 255, 255, 0]));
      check "length 7f ff ff ff (31 bits, over the input)"
        (rejects (bytes [0x30, 0x84, 127, 255, 255, 255, 0]));
      check "five-octet length" (rejects (bytes [0x30, 0x85, 1, 0, 0, 0, 0, 0]));
      check "tag number over 31 bits"
        (rejects (bytes [0x3F, 0x88, 0x80, 0x80, 0x80, 0x00, 0x00]));
      checkIntList "OID arc 2147483647"
        ([1, 3, 2147483647], keyArcs [43, 0x87, 0xFF, 0xFF, 0xFF, 0x7F]);
      check "OID arc 2147483648" (rejects (keyed [43, 0x88, 0x80, 0x80, 0x80, 0x00]));
      check "OID 2.25.4294967296"
        (rejects (keyed [0x69, 0x90, 0x80, 0x80, 0x80, 0x00]));
      check "child running past its parent"
        (rejects (setByte (leafDer, find 0 + 2, 184)));
      check "inner and outer signature algorithms differ"
        (let
           fun certWith outer =
             sq [ sq [ tlv (2, str 1), sha256Rsa, sq [], sq [t, t]
                     , sq [], sq [sq [oidPkcs1 1], tlv (3, str 0)] ]
                , outer, tlv (3, str 0) ]
         in not (rejects (certWith sha256Rsa))
            andalso rejects (certWith (sq [oidPkcs1 13, tlv (5, "")]))
            andalso rejects (certWith (sq [oidPkcs1 11]))
         end)
    end

  (* ---- certificates built field by field ---- *)

  val keyInfo = sq [sq [oidPkcs1 1, tlv (5, "")], tlv (3, str 0)]
  val twoTimes = sq [tlv (23, "260622004517Z"), tlv (23, "270622004517Z")]
  val v3 = tlv (0xA0, tlv (2, str 2))
  val serial1 = tlv (2, str 1)
  (* [front]: version and serial; [tail]: what follows the SPKI *)
  fun certParts { front, subject, spki, tail, sigBits, extra } =
    sq ([ sq (front @ [sha256Rsa, sq [], twoTimes, subject, spki] @ tail)
        , sha256Rsa, sigBits ] @ extra)
  fun certFront front =
    certParts { front = front, subject = sq [], spki = keyInfo, tail = []
              , sigBits = tlv (3, str 0), extra = [] }
  fun certSubject subject =
    certParts { front = [v3, serial1], subject = subject, spki = keyInfo, tail = []
              , sigBits = tlv (3, str 0), extra = [] }
  fun certTail (front, tail) =
    certParts { front = front, subject = sq [], spki = keyInfo, tail = tail
              , sigBits = tlv (3, str 0), extra = [] }
  fun certSpki spki =
    certParts { front = [v3, serial1], subject = sq [], spki = spki, tail = []
              , sigBits = tlv (3, str 0), extra = [] }
  fun certEnd (sigBits, extra) =
    certParts { front = [v3, serial1], subject = sq [], spki = keyInfo, tail = []
              , sigBits = sigBits, extra = extra }

  fun suiteSerials () =
    let
      fun cert body = certFront [v3, tlv (2, bytes body)]
      fun serial (name, body, value, hex) =
        let val c = X509.parse (cert body)
        in checkString name ( value ^ " " ^ hex
                            , BigInt.toString (X509.serialNumber c) ^ " " ^ X509.serialHex c) end
        handle X509.X509 m => check (name ^ ": " ^ m) false
      val minus = BigInt.toString (BigInt.fromInt ~1)
      val minus = String.substring (minus, 0, 1)       (* BigInt's own sign *)
    in
      section "serial numbers";
      serial ("7f", [0x7F], "127", "7f");
      serial ("00 80", [0, 0x80], "128", "80");
      serial ("00", [0], "0", "00");
      serial ("ff is -1", [0xFF], minus ^ "1", "-01");
      serial ("80 is -128", [0x80], minus ^ "128", "-80");
      serial ("ff 7f is -129", [0xFF, 0x7F], minus ^ "129", "-81");
      serial ("ff 00 is -256", [0xFF, 0], minus ^ "256", "-0100");
      check "empty serial" (rejects (cert []));
      check "00 05 is not minimal" (rejects (cert [0, 5]));
      check "ff 80 is not minimal" (rejects (cert [0xFF, 0x80]));
      check "OCTET STRING as serial" (rejects (certFront [v3, tlv (4, str 1)]))
    end

  fun suiteStrings () =
    let
      fun subject (tag, ns) =
        certSubject (sq [tlv (0x31, sq [tlv (6, bytes [85, 4, 3]), tlv (tag, bytes ns)])])
      fun reads name (tag, ns, expected) =
        checkString name (expected, cnOf (X509.parse (subject (tag, ns)))
                                    handle X509.X509 m => "X509 " ^ m)
      fun bad name (tag, ns) = check name (rejects (subject (tag, ns)))
      val chars = List.map Char.ord o String.explode
    in
      section "attribute value strings";
      reads "BMPString" (30, [0, 65, 0, 66], "AB");
      reads "BMPString U+20AC" (30, [0x20, 0xAC], "\226\130\172");
      reads "BMPString surrogate pair U+1F600" (30, [0xD8, 0x3D, 0xDE, 0], "\240\159\152\128");
      reads "UniversalString U+1F600" (28, [0, 1, 0xF6, 0], "\240\159\152\128");
      reads "TeletexString is Latin-1" (20, [65, 0xE9], "A\195\169");
      reads "UTF8String" (12, [0xC3, 0xA9, 0xF0, 0x9F, 0x98, 0x80], "\195\169\240\159\152\128");
      reads "PrintableString" (19, chars "*.a-B & (c)", "*.a-B & (c)");
      reads "IA5String" (22, chars "a@b_c", "a@b_c");
      reads "a value that is no string stays raw" (3, [0, 0xFF], "\000\255");
      bad "odd BMPString" (30, [0, 65, 0]);
      bad "lone surrogate in a BMPString" (30, [0xD8, 0x3D, 0, 65]);
      bad "lone surrogate at the end of a BMPString" (30, [0xD8, 0x3D]);
      bad "UniversalString of 5 octets" (28, [0, 0, 0, 65, 0]);
      bad "UniversalString over 10FFFF" (28, [0, 0x11, 0, 0]);
      bad "UniversalString over 31 bits" (28, [0xFF, 0, 0, 0]);
      bad "UTF8String ff" (12, [0xFF]);
      bad "UTF8String overlong" (12, [0xC0, 0x80]);
      bad "UTF8String surrogate" (12, [0xED, 0xA0, 0x80]);
      bad "UTF8String truncated" (12, [65, 0xE2, 0x82]);
      reads "PrintableString with @ _ * &" (19, chars "*.a_b@c & d", "*.a_b@c & d");
      bad "PrintableString with a NUL" (19, [97, 0, 98]);
      bad "PrintableString with a high octet" (19, [97, 0xE9]);
      bad "IA5String with a high octet" (22, [0xE9])
    end

  fun suiteStrictDer () =
    let
      fun bad name der = check name (rejects der)
      fun good name der = check name (not (rejects der))
      fun extn (arc, parts) = sq (tlv (6, bytes [85, 29, arc]) :: parts)
      fun octets s = tlv (4, s)
      fun bc parts = extn (19, [octets (sq parts)])
      val true' = tlv (1, str 255)
      fun exts es = tlv (0xA3, sq es)
      fun v3Tail tail = certTail ([v3, serial1], tail)
      fun constraints parts = X509.basicConstraints (X509.parse (v3Tail [exts [bc parts]]))
      val plain = certEnd (tlv (3, str 0), [])
      (* the same certificate with its outer length in more octets than needed *)
      fun longLen lenOctets =
        str 0x30 ^ bytes lenOctets ^ String.extract (plain, 2, NONE)
      val n = String.size plain - 2
    in
      section "strict DER and types";
      checkBool "the base certificate has a short length" (true, n < 128);
      good "base certificate" plain;
      bad "length 81 xx under 128" (longLen [0x81, n]);
      bad "length 82 00 xx" (longLen [0x82, 0, n]);
      bad "30 81 02 05 00" (bytes [0x30, 0x81, 2, 5, 0]);
      bad "SET as Certificate" (str 0x31 ^ String.extract (plain, 1, NONE));
      bad "fourth element in Certificate" (certEnd (tlv (3, str 0), [tlv (5, "")]));
      bad "OCTET STRING as signature" (certEnd (tlv (4, str 0), []));
      bad "signature without the unused-bits octet" (certEnd (tlv (3, ""), []));
      checkString "signature with 4 unused bits is shifted right"
        (bytes [0x0A, 0xBC], X509.signatureValue
                               (X509.parse (certEnd (tlv (3, bytes [4, 0xAB, 0xC0]), []))));
      bad "signature with unused bits that are not zero"
        (certEnd (tlv (3, bytes [4, 0xF1]), []));
      bad "signature with 9 unused bits" (certEnd (tlv (3, bytes [9, 0]), []));
      bad "version 4" (certFront [tlv (0xA0, tlv (2, str 3)), serial1]);
      bad "negative version" (certFront [tlv (0xA0, tlv (2, str 255)), serial1]);
      good "no version" (certFront [serial1]);
      bad "SPKI without a key" (certSpki (sq [sq [oidPkcs1 1]]));
      bad "OCTET STRING as OID" (certSpki (sq [sq [tlv (4, bytes [42, 3])], tlv (3, str 0)]));
      bad "OID arc with leading zeros"
        (certSpki (sq [sq [tlv (6, bytes [42, 0x80, 3])], tlv (3, str 0)]));
      bad "OCTET STRING as time"
        (sq [ sq [ v3, serial1, sha256Rsa, sq []
                 , sq [tlv (0x97, "260622004517Z"), tlv (23, "270622004517Z")]
                 , sq [], keyInfo ]
            , sha256Rsa, tlv (3, str 0) ]);

      good "unique identifiers before the extensions"
        (v3Tail [tlv (0x81, bytes [0, 1]), tlv (0x82, bytes [0, 1]), exts [bc []]]);
      bad "extensions before a unique identifier"
        (v3Tail [exts [bc []], tlv (0x82, bytes [0, 1])]);
      bad "two extension lists" (v3Tail [exts [bc []], exts []]);
      bad "stray element after the SPKI" (v3Tail [tlv (5, "")]);
      bad "extensions in a v1 certificate" (certTail ([serial1], [exts [bc []]]));
      bad "extensions in a v2 certificate"
        (certTail ([tlv (0xA0, tlv (2, str 1)), serial1], [exts [bc []]]));
      bad "the same extension twice" (v3Tail [exts [bc [true'], bc []]]);
      bad "critical = 01" (v3Tail [exts [extn (19, [tlv (1, str 1), octets (sq [])])]]);
      bad "BOOLEAN of two octets"
        (v3Tail [exts [extn (19, [tlv (1, bytes [255, 255]), octets (sq [])])]]);
      good "critical = 00" (v3Tail [exts [extn (19, [tlv (1, str 0), octets (sq [])])]]);
      bad "extension value that is no OCTET STRING" (v3Tail [exts [extn (19, [sq []])]]);
      bad "extension with a fourth element"
        (v3Tail [exts [extn (19, [true', octets (sq []), tlv (5, "")])]]);

      check "basicConstraints CA, pathLen 3"
        (constraints [true', tlv (2, str 3)] = SOME { ca = true, pathLen = SOME 3 });
      check "basicConstraints empty"
        (constraints [] = SOME { ca = false, pathLen = NONE });
      check "basicConstraints CA = 01 is not a CA" (constraints [tlv (1, str 1)] = NONE);
      check "basicConstraints with a negative pathLen"
        (constraints [true', tlv (2, str 255)] = NONE)
    end

  fun suitePssParams () =
    let
      fun ctx (n, body) = tlv (0xA0 + n, body)
      fun algOf params =
        X509.signatureAlg (X509.parse
          (mini (sq [oidPkcs1 10, sq params], tlv (23, "260622004517Z"), oidPkcs1 1)))
      fun hash h = ctx (0, sq [h, tlv (5, "")])
      fun mgf h = ctx (1, sq [oidPkcs1 8, sq [h, tlv (5, "")]])
      fun salt n = ctx (2, tlv (2, str n))
      fun trailer n = ctx (3, tlv (2, str n))
      val sha256 = oidSha2 1 and sha384 = oidSha2 2 and sha512 = oidSha2 3
      val unknown = X509.UnknownSigAlg [1,2,840,113549,1,1,10]
      fun pss (h, n) = X509.RsaPss { hash = h, saltLen = n }
      fun unsupported pem =
        case X509.verifySelfSigned (one pem) of X509.Unsupported _ => true | _ => false
    in
      section "RSASSA-PSS parameters";
      check "defaults are SHA-1, salt 20" (algOf [] = pss (Rsa.SHA1, 20));
      check "sha512 with mgf1-sha512"
        (algOf [hash sha512, mgf sha512, salt 64] = pss (Rsa.SHA512, 64));
      check "explicit trailer 1"
        (algOf [hash sha256, mgf sha256, salt 32, trailer 1] = pss (Rsa.SHA256, 32));
      check "trailer 2" (algOf [hash sha256, mgf sha256, salt 32, trailer 2] = unknown);
      check "sha384" (algOf [hash sha384, mgf sha384, salt 48] = unknown);
      check "sha256 with mgf1-sha512" (algOf [hash sha256, mgf sha512, salt 32] = unknown);
      check "sha256 with the default mgf1-sha1" (algOf [hash sha256, salt 32] = unknown);
      check "default sha1 with mgf1-sha256" (algOf [mgf sha256] = unknown);
      check "mask function other than MGF1"
        (algOf [hash oidSha1, ctx (1, sq [oidPkcs1 9, sq [oidSha1]])] = unknown);
      check "OpenSSL sha384 PSS certificate is unsupported, not Failed"
        (unsupported pssSha384Pem);
      check "OpenSSL sha256/mgf1-sha1 PSS certificate is unsupported, not Failed"
        (unsupported pssMgfSha1Pem)
    end

  fun suiteChainSearch () =
    let
      val rootB = one rootBPem and interB = one interBPem
      val pRoot = one pathRootPem
      val pInter0 = one pathInter0Pem and pInter1 = one pathInter1Pem
      val pSub = one pathSubPem and pLeaf = one pathLeafPem
      val pSelf = one pathSelfPem and pSelfLeaf = one pathSelfLeafPem
      fun chain (cert, intermediates, roots) =
        X509.verifyChain { cert = cert, intermediates = intermediates
                         , roots = roots, time = tValid }
      fun ok r = r = X509.ChainOk
      fun bad r = case r of X509.ChainError _ => true | _ => false
    in
      section "chain search and path length";
      check "same-named root with another key first" (ok (chain (inter, [], [rootB, root])));
      check "same-named root with another key last" (ok (chain (inter, [], [root, rootB])));
      check "only the wrong same-named root" (bad (chain (inter, [], [rootB])));
      check "same-named intermediate with another key first"
        (ok (chain (leaf, [interB, inter], [rootB, root])));
      check "only the wrong same-named intermediate"
        (bad (chain (leaf, [interB], [rootB, root])));
      check "pathlen:0 CA followed by another CA"
        (chain (pLeaf, [pSub, pInter0], [pRoot])
         = X509.ChainError "path length constraint exceeded");
      check "pathlen:1 CA followed by another CA" (ok (chain (pLeaf, [pSub, pInter1], [pRoot])));
      check "both CA certificates offered, the pathlen:1 one is found"
        (ok (chain (pLeaf, [pSub, pInter0, pInter1], [pRoot])));
      check "pathlen:0 CA may issue a CA that is itself the target"
        (ok (chain (pSub, [pInter0], [pRoot])));
      check "a pathlen:0 trust anchor is limited too"
        (bad (chain (pLeaf, [pSub], [pInter0]))
         andalso ok (chain (pSub, [], [pInter0])));
      check "a self-issued CA does not count against pathlen:0"
        (ok (chain (pSelfLeaf, [pSelf, pInter0], [pRoot])));
      check "a self-issued CA without a root ends with an error"
        (bad (chain (pSelfLeaf, [pSelf, pInter0], [])))
    end

  (* Hostile inputs: many cross-certificates between two names.  Work is
     bounded, so these finish at once; an unbounded search takes hours. *)
  fun suiteHostileChains () =
    let
      fun keyFrom seed =
        let val state = ref (seed : int)
            fun next () = ( state := (!state * 75 + 74) mod 65537
                          ; Char.chr (!state mod 256) )
        in Rsa.generate { bits = 512, e = BigInt.fromInt 65537
                        , randomBytes = fn n => CharVector.tabulate (n, fn _ => next ()) }
        end
      val ka = keyFrom 1 and kb = keyFrom 2
      fun dn text = sq [tlv (0x31, sq [tlv (6, bytes [85, 4, 3]), tlv (12, text)])]
      val isCa = tlv (0xA3, sq [sq [ tlv (6, bytes [85, 29, 19])
                                   , tlv (4, sq [tlv (1, str 255)]) ]])
      fun certOf (serial, subject, issuer, spki, sign) =
        let val tbs = sq [ tlv (0xA0, tlv (2, str 2)), tlv (2, bytes [1, serial div 256, serial mod 256])
                         , sha256Rsa, dn issuer
                         , sq [tlv (23, "260101000000Z"), tlv (23, "300101000000Z")]
                         , dn subject, spki, isCa ]
        in X509.parse (sq [tbs, sha256Rsa, tlv (3, str 0 ^ sign tbs)]) end
      fun signer (k : Rsa.keypair) tbs =
        Rsa.sign { priv = #priv k, hash = Rsa.SHA256, msg = tbs }
      val spkiA = Rsa.encodeSpkiDer (#pub ka) and spkiB = Rsa.encodeSpkiDer (#pub kb)
      val leafA = certOf (1, "leaf", "A", spkiB, signer ka)
      val rootR = certOf (2, "R", "R", spkiA, signer ka)
      fun many k f = List.tabulate (k, f)
      val aByB = many 40 (fn i => certOf (100 + i, "A", "B", spkiA, signer kb))
      val bByA = many 40 (fn i => certOf (300 + i, "B", "A", spkiB, signer ka))
      val bByR = certOf (500, "B", "R", spkiB, signer ka)
      (* same name as B, a different key each, none of which signed anything *)
      val fakeB = many 20 (fn i =>
        certOf (600 + i, "B", "R"
               , Rsa.encodeSpkiDer { n = BigInt.add (#n (#pub kb), BigInt.fromInt (2 * i + 2))
                                   , e = BigInt.fromInt 65537 }
               , fn _ => "bad"))
      fun chain intermediates =
        X509.verifyChain { cert = leafA, intermediates = intermediates
                         , roots = [rootR], time = tValid }
    in
      section "hostile cross-certificates";
      check "40 + 40 cross-certificates without a root are rejected"
        (case chain (aByB @ bByA) of X509.ChainError _ => true | _ => false);
      check "a real path behind 40 + 40 cross-certificates is found"
        (chain (aByB @ bByA @ [bByR]) = X509.ChainOk);
      check "many keys under one name hit the signature limit"
        (chain (aByB @ fakeB) = X509.ChainError "too many signature checks");
      check "a real path behind some wrong keys is found"
        (chain (hd aByB :: fakeB @ [bByR]) = X509.ChainOk)
    end

  fun suiteTimeCompare () =
    ( section "time comparison"
    ; check "notBefore < notAfter" (X509.compareTime (X509.notBefore leaf, X509.notAfter leaf) = LESS)
    ; check "now after notAfter detected"
        (X509.compareTime (tExpired, X509.notAfter leaf) = GREATER) )

  fun suitePemMulti () =
    let val all = X509.parsePem (rootPem ^ intermediatePem ^ leafPem)
    in
      section "PEM multi-block parsing";
      checkInt "parsePem returns 3 certs" (3, List.length all)
    end

  fun run () =
    ( suiteParseFields ()
    ; suiteValidity ()
    ; suiteExtensions ()
    ; suiteAlgAndKey ()
    ; suiteVerify ()
    ; suiteTamper ()
    ; suiteChain ()
    ; suiteChainSearch ()
    ; suiteHostileChains ()
    ; suiteTimeForms ()
    ; suiteDerBounds ()
    ; suiteSerials ()
    ; suiteStrings ()
    ; suiteStrictDer ()
    ; suitePssParams ()
    ; suiteTimeCompare ()
    ; suitePemMulti () )
end
