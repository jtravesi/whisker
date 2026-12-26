app.post('/import', (req: Request, res: Response) => {
  // ruleid: express-xxe
  libxml.parseXml(req.body, { noent: true })
  const text = req.file.buffer.toString()
  // ruleid: express-xxe
  XmlDocument.fromString(text, { option: ParseOption.XML_PARSE_NOENT | ParseOption.XML_PARSE_DTDLOAD })
  // ok: express-xxe
  libxml.parseXml(req.body)
  // ok: express-xxe
  libxml.parseXml(req.body, { noent: false })
  // ok: express-xxe
  XmlDocument.fromString(text, { option: ParseOption.XML_PARSE_NOBLANKS })
  // ok: express-xxe
  libxml.parseXml(template, { noent: true })
})

function upload ({ file }: Request, res: Response, next: NextFunction) {
  const data = file.buffer.toString()
  const option = lib.ParseOption.XML_PARSE_NOENT | lib.ParseOption.XML_PARSE_DTDLOAD
  const sandbox = { lib, data, option }
  vm.createContext(sandbox)
  // ruleid: express-xxe
  vm.runInContext('lib.XmlDocument.fromString(data, { option })', sandbox)
}
