# Test cases for berite.ruby.xml-external-entities (opengrep --test). AGPL-3.0, see LICENSE.
class FeedImport
  def parse(xml)
    # ruleid: berite.ruby.xml-external-entities
    doc = Nokogiri::XML(xml, nil, nil, Nokogiri::XML::ParseOptions::DEFAULT_XML | Nokogiri::XML::ParseOptions::NOENT)
    other = Nokogiri::XML(xml) do |config|
      # ruleid: berite.ruby.xml-external-entities
      config.strict.noent
    end
    # ok: berite.ruby.xml-external-entities
    safe = Nokogiri::XML(xml) { |config| config.strict.nonet }
    [doc, other, safe]
  end
end
