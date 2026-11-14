// schrodinger-names: find the names of people, places and organizations in
// text, with the language tagger that ships with macOS. On-device.
//
//   schrodinger-names < text        one text, read to end of input
//   schrodinger-names --lines       one JSON string per input line (for evaluation)
//
// Prints, per text, a JSON array of {"start", "end", "kind"} with UTF-8 byte
// offsets and kind one of "PERSON", "PLACE", "ORG".

import Foundation
import NaturalLanguage

struct Found: Encodable {
    let start: Int
    let end: Int
    let kind: String
}

func names(in text: String) -> [Found] {
    let tagger = NLTagger(tagSchemes: [.nameType])
    tagger.string = text
    var out: [Found] = []
    let options: NLTagger.Options = [.omitWhitespace, .omitPunctuation, .joinNames]
    tagger.enumerateTags(in: text.startIndex..<text.endIndex, unit: .word, scheme: .nameType, options: options) { tag, range in
        let kind: String?
        switch tag {
        case .personalName?: kind = "PERSON"
        case .placeName?: kind = "PLACE"
        case .organizationName?: kind = "ORG"
        default: kind = nil
        }
        if let kind {
            let start = text.utf8.distance(from: text.utf8.startIndex, to: range.lowerBound.samePosition(in: text.utf8) ?? text.utf8.startIndex)
            let end = text.utf8.distance(from: text.utf8.startIndex, to: range.upperBound.samePosition(in: text.utf8) ?? text.utf8.endIndex)
            out.append(Found(start: start, end: end, kind: kind))
        }
        return true
    }
    return out
}

func emit(_ found: [Found]) {
    let data = (try? JSONEncoder().encode(found)) ?? Data("[]".utf8)
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data("\n".utf8))
}

if CommandLine.arguments.contains("--lines") {
    while let line = readLine(strippingNewline: true) {
        let text = (try? JSONDecoder().decode(String.self, from: Data(line.utf8))) ?? ""
        emit(names(in: text))
    }
} else {
    let input = FileHandle.standardInput.readDataToEndOfFile()
    emit(names(in: String(decoding: input, as: UTF8.self)))
}
