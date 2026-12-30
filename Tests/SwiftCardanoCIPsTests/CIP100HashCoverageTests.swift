import Foundation
import SwiftCardanoCore
import Testing

@testable import SwiftCardanoCIPs

/// What a CIP-100 body hash covers: in strict mode, a change to the body
/// changes the hash or is an error.
@Suite("CIP-100 — what the body hash covers")
struct CIP100HashCoverageTests {
    static let cip108Context = #"""
    {
      "CIP100": "https://github.com/cardano-foundation/CIPs/blob/master/CIP-0100/README.md#",
      "CIP108": "https://github.com/cardano-foundation/CIPs/blob/master/CIP-0108/README.md#",
      "hashAlgorithm": "CIP100:hashAlgorithm",
      "body": {"@id": "CIP108:body", "@context": {
        "references": {"@id": "CIP108:references", "@container": "@set", "@context": {
          "GovernanceMetadata": "CIP100:GovernanceMetadataReference",
          "label": "CIP100:reference-label",
          "uri": "CIP100:reference-uri",
          "referenceHash": {"@id": "CIP108:referenceHash", "@context": {
            "hashDigest": "CIP108:hashDigest", "hashAlgorithm": "CIP100:hashAlgorithm"}}}},
        "title": "CIP108:title", "abstract": "CIP108:abstract",
        "motivation": "CIP108:motivation", "rationale": "CIP108:rationale"}}
    }
    """#

    static func document(_ body: String) -> Data {
        Data(#"{"@context": \#(cip108Context), "hashAlgorithm": "blake2b-256", "body": \#(body)}"#.utf8)
    }

    static func hash(_ body: String, strict: Bool = true) async throws -> String {
        CIP100SpecVectorTests.hex(try await CIP100.canonicalBodyHash(of: document(body), strict: strict))
    }

    static let texts = #""title": "Withdraw", "abstract": "Short", "motivation": "Because", "rationale": "I APPROVE""#
    static let reference = #""@type": "GovernanceMetadata", "label": "One", "uri": "ipfs://one""#
    static let body = #"{\#(texts), "references": [{\#(reference)}]}"#

    // MARK: Recorded hashes

    @Test("A CIP-108 document keeps its hash", arguments: [true, false])
    func cip108Hash(strict: Bool) async throws {
        let hash = try await Self.hash(Self.body, strict: strict)
        #expect(hash == "122ea9a0a86db889df118c9406e1debf2e0b874903f58aab57306e45908e4dde")
    }

    @Test("The CIP-100 example keeps its published hash", arguments: [true, false])
    func cip100Hash(strict: Bool) async throws {
        let hash = try await CIP100.canonicalBodyHash(of: CIP100SpecVectorTests.example(), strict: strict)
        #expect(CIP100SpecVectorTests.hex(hash) == "6d17e71c5793ed5945f58bf48e13bb1b3543187ab9c2afbd280a21afb4a90d35")
    }

    /// CIP-119's example uses `contentUrl` and `sha256`, which its context does
    /// not define, so the hash leaves them out and strict mode refuses it.
    @Test("The CIP-119 example keeps its lenient hash, and strict mode refuses it")
    func cip119Hash() async throws {
        let path = try #require(Bundle.module.path(forResource: "drep", ofType: "jsonld", inDirectory: "data"))
        let example = try Data(contentsOf: URL(fileURLWithPath: path))
        let hash = try await CIP100.canonicalBodyHash(of: example, strict: false)
        #expect(CIP100SpecVectorTests.hex(hash) == "a7a5cf6bfcad40e7b43653dae26344d6fbb5d7a2ef8de56a5e43703b298b94b5")
        await #expect(throws: CIP100Error.self) { try await CIP100.canonicalBodyHash(of: example) }
    }

    @Test("An image and doNotList can be signed in strict mode, and the signature covers them")
    func cip119ImageAndDoNotList() async throws {
        func metadata(
            url: String = "https://example.com/a.png", sha256: String? = "aa", doNotList: Bool = true
        ) throws -> Data {
            Data(try #require(try DRepMetadata(
                paymentAddress: nil, givenName: "Alice", image: ImageObject(contentUrl: url, sha256: sha256),
                objectives: nil, motivations: nil, qualifications: nil, references: nil, doNotList: doNotList
            ).toJSON()).utf8)
        }
        let hash = try await CIP100.canonicalBodyHash(of: metadata())
        for changed in [
            try metadata(url: "https://example.com/b.png"), try metadata(sha256: "bb"),
            try metadata(sha256: nil), try metadata(doNotList: false),
        ] {
            #expect(try await CIP100.canonicalBodyHash(of: changed) != hash)
        }
        // doNotList alone, without an image
        let unlisted = DRepMetadata(
            paymentAddress: nil, givenName: "Alice", image: nil, objectives: nil, motivations: nil,
            qualifications: nil, references: nil, doNotList: true)
        _ = try await CIP100.canonicalBodyHash(of: Data(try #require(try unlisted.toJSON()).utf8))
    }

    @Test("A CIP-119 document without an image keeps its hash", arguments: [true, false])
    func cip119StrictHash(strict: Bool) async throws {
        let metadata = DRepMetadata(
            paymentAddress: nil, givenName: "Alice", image: nil, objectives: "Govern well.", motivations: nil,
            qualifications: nil, references: [Reference(type: "Link", label: "Site", uri: "https://example.com/")])
        let document = Data(try #require(try metadata.toJSON()).utf8)
        let hash = try await CIP100.canonicalBodyHash(of: document, strict: strict)
        #expect(CIP100SpecVectorTests.hex(hash) == "8fa27cc895bb3406ce7743620bbbff67ddfbf96145bf156c33b9014af53008d1")
    }

    // MARK: Added content

    @Test("Content that the hash would leave out is refused", arguments: [
        #""@language": "I REJECT""#,
        #""@language": "de""#,
        #""@direction": "rtl""#,
        #""@index": "I REJECT""#,
        #""@type": "I-REJECT""#,
        #""@type": "Other""#,
        #""@type": []"#,
        #""@graph": []"#,
        #""@included": []"#,
        #""@included": [{"@id": "https://example.com/i-reject"}]"#,
        #""@reverse": {}"#,
        #""@reverse": {"I REJECT": {"title": "x"}}"#,
        #""@nest": {"comment": "I REJECT"}"#,
        #""@nest": []"#,
        #""@id": null"#,
        #""@unknown": "I REJECT""#,
        #""comment": "I REJECT""#,
        #""comment": null"#,
        #""comment": []"#,
        #""https://example.com/I REJECT": "x""#,
    ])
    func addedToBody(entry: String) async throws {
        await #expect(throws: CIP100Error.self) {
            try await Self.hash(#"{\#(Self.texts), "references": [{\#(Self.reference)}], \#(entry)}"#)
        }
    }

    @Test("A value that carries more than the hash would cover is refused", arguments: [
        #"{"@value": "I APPROVE", "@index": "I REJECT"}"#,
        #"{"@value": "I APPROVE", "@direction": "rtl"}"#,
        #"{"@value": "I APPROVE", "@language": "I REJECT"}"#,
        #"{"@value": "I APPROVE", "@type": "I REJECT"}"#,
        #"{"@value": null, "@type": "https://example.com/i-reject"}"#,
        #"["I APPROVE", {"@value": null}]"#,
        #"["I APPROVE", {"@language": "I REJECT"}]"#,
        #"["I APPROVE", {"@id": "I REJECT"}]"#,
        #"{"@set": ["I APPROVE"], "@index": "I REJECT"}"#,
        #"{"@list": ["I APPROVE", null]}"#,
    ])
    func extendedValue(rationale: String) async throws {
        await #expect(throws: CIP100Error.self) {
            try await Self.hash(Self.body.replacingOccurrences(of: #""I APPROVE""#, with: rationale))
        }
    }

    @Test("Accepted changes give different hashes")
    func differentHashes() async throws {
        let bodies = [
            Self.body,
            Self.body.replacingOccurrences(of: "I APPROVE", with: "I REJECT"),
            Self.body.replacingOccurrences(of: #""I APPROVE""#, with: #"["I APPROVE", "I REJECT"]"#),
            Self.body.replacingOccurrences(of: #""I APPROVE""#, with: #"{"@value": "I APPROVE", "@language": "de"}"#),
            Self.body.replacingOccurrences(of: #""I APPROVE""#, with: #"{"@list": []}"#),
            Self.body.replacingOccurrences(of: #""I APPROVE""#, with: #"{"@list": ["I APPROVE"]}"#),
            Self.body.replacingOccurrences(of: #""I APPROVE""#, with: "[]"),
            #"{\#(Self.texts), "references": []}"#,
            #"{\#(Self.texts), "references": [{\#(Self.reference)}, {\#(Self.reference)}]}"#,
            #"{\#(Self.texts), "@id": "https://example.com/body", "references": [{\#(Self.reference)}]}"#,
            #"{\#(Self.texts), "@type": "https://example.com/T", "references": [{\#(Self.reference)}]}"#,
        ]
        var hashes: Set<String> = []
        for body in bodies { hashes.insert(try await Self.hash(body)) }
        #expect(hashes.count == bodies.count)
    }

    @Test("Content that means nothing in JSON-LD leaves the hash as it is")
    func equivalentBodies() async throws {
        let plain = try await Self.hash(#"{\#(Self.texts)}"#)
        for entry in [#""references": []"#, #""references": null"#, #""references": [null]"#, #""@id": "_:body""#] {
            #expect(try await Self.hash(#"{\#(Self.texts), \#(entry)}"#) == plain)
        }
        let repeated = Self.body.replacingOccurrences(of: #""I APPROVE""#, with: #"["I APPROVE", "I APPROVE", null]"#)
        #expect(try await Self.hash(repeated) == Self.hash(Self.body))
    }

    @Test("A signature does not verify a document with content added to its body")
    func addedAfterSigning() async throws {
        let signed = try await SecurityRegressionTests.sign(Self.document(Self.body))
        #expect(try await CIP100.verifyMetadata(signed).allValid)
        let text = String(decoding: signed, as: UTF8.self)
        for entry in [#""@language":"I REJECT""#, #""@index":"I REJECT""#, #""comment":"I REJECT""#] {
            let changed = text.replacingOccurrences(of: #""rationale":"I APPROVE""#, with: #""rationale":"I APPROVE",\#(entry)"#)
            #expect(changed != text)
            await #expect(throws: CIP100Error.self) { try await CIP100.verifyMetadata(Data(changed.utf8)) }
        }
    }

    @Test("A body without content is refused", arguments: ["null", "[]", "[null]"])
    func emptyBody(body: String) async throws {
        await #expect(throws: CIP100Error.self) { try await Self.hash(body) }
    }

    // MARK: Undefined types

    @Test("References accept the types that the CIPs name",
          arguments: ["GovernanceMetadata", "Other", "Link", "Identity", "RelevantArticles"])
    func knownReferenceTypes(type: String) async throws {
        _ = try await Self.hash(#"{\#(Self.texts), "references": [{"@type": "\#(type)", "label": "One", "uri": "ipfs://one"}]}"#)
    }

    @Test("Any other undefined type is refused with a clear error", arguments: [
        #""references": [{"@type": "I REJECT", "label": "One"}]"#,
        #""references": [{"@type": "other", "label": "One"}]"#,
        #""references": [{"@type": "ImageObject", "label": "One"}]"#,
        #""references": [{"@type": ["Other", "Link"], "label": "One"}]"#,
        #""references": [{"@type": ["Other", "https://example.com/T"], "label": "One"}]"#,
        #""references": [{"label": "One", "referenceHash": {"@type": "Other", "hashDigest": "aa"}}]"#,
        #""abstract": {"@type": "Other", "title": "x"}"#,
        #""@type": "Other""#,
    ])
    func unknownTypes(entry: String) async throws {
        do {
            _ = try await Self.hash(#"{"title": "T", \#(entry)}"#)
            Issue.record("accepted \(entry)")
        } catch CIP100Error.canonicalizationFailed(let message) {
            #expect(message.contains("@type"))
        }
    }

    // MARK: Parsing

    @Test("Input that parsers read differently is refused in both modes", arguments: [true, false], [
        #"{"title": "I APPROVE", "title": "I REJECT"}"#,
        #"{"title": "I APPROVE", "titl\u0065": "I REJECT"}"#,
        #"{"title": 9007199254740993000000}"#,
        #"{"title": 1e400}"#,
        #"{"title": 01}"#,
        #"{"title": "\ud800"}"#,
    ])
    func ambiguousJSON(strict: Bool, body: String) async throws {
        await #expect(throws: CIP100Error.self) { try await Self.hash(body, strict: strict) }
    }

    @Test("Signing keeps every other field of the document")
    func signingKeepsContent() async throws {
        let extra = #""extra": {"yes": true, "none": null, "whole": -7, "half": 0.5, "text": "é \u0001 /", "list": [1, []]}"#
        let document = Data(#"{"@context": \#(Self.cip108Context), \#(extra), "body": \#(Self.body)}"#.utf8)
        let signed = try await SecurityRegressionTests.sign(document)
        var after = try #require(try JSONSerialization.jsonObject(with: signed) as? [String: Any])
        #expect((after.removeValue(forKey: "authors") as? [Any])?.count == 1)
        let before = try #require(try JSONSerialization.jsonObject(with: document) as? NSDictionary)
        #expect(before == after as NSDictionary)
    }

    @Test("Documents at the nesting limit throw or hash, on any thread")
    func nestingLimit() async throws {
        for depth in [50, 62, 63, 64, 65] {
            let nested = String(repeating: #"{"abstract":"#, count: depth) + #""x""# + String(repeating: "}", count: depth)
            do { _ = try await Self.hash(nested) } catch { #expect(error is CIP100Error) }
        }
    }
}
