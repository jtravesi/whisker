from lxml import etree
import xml.sax
from xml.sax.handler import feature_external_ges

# ruleid: py-xxe-parser
parser = etree.XMLParser(resolve_entities=True)
sax = xml.sax.make_parser()
# ruleid: py-xxe-parser
sax.setFeature(xml.sax.handler.feature_external_ges, True)
# ok: py-xxe-parser
safe = etree.XMLParser(resolve_entities=False, no_network=True)
# ok: py-xxe-parser
sax.setFeature(xml.sax.handler.feature_external_ges, False)
