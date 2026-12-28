use crate::{
    Time,
    der::{Der, oid},
};

/// A certificate's parts (RFC 5280 section 4.1).
pub(crate) struct X509<'a> {
    pub serial: Der<'a>,
    pub issuer: Der<'a>,
    pub starts: Time,
    pub expires: Time,
    pub subject: Der<'a>,
    /// Its algorithm, then the key itself.
    pub key: Der<'a>,
    /// Each an identifier, and at the end its value.
    extensions: Vec<Vec<Der<'a>>>,
}

impl<'a> X509<'a> {
    pub fn new(der: &'a [u8]) -> Option<X509<'a>> {
        let [body, _, _] = Der::new(der)?.children()[..] else {
            return None;
        };
        let mut fields = body.children();
        if fields.first()?.tag == 0xA0 {
            fields.remove(0);
        }
        let [serial, _, issuer, validity, subject, key, more @ ..] = &fields[..] else {
            return None;
        };
        let [starts, expires] = validity.children()[..] else {
            return None;
        };
        let extensions = more.iter().find(|f| f.tag == 0xA3);
        let extensions = extensions.and_then(|f| f.children().first().map(Der::children));
        Some(X509 {
            serial: *serial,
            issuer: *issuer,
            starts: starts.time()?,
            expires: expires.time()?,
            subject: *subject,
            key: *key,
            extensions: (extensions.unwrap_or_default().iter())
                .map(Der::children)
                .collect(),
        })
    }

    pub fn extension(&self, arcs: &[u32]) -> Option<Der<'a>> {
        let wanted = oid(arcs);
        let mut all = self.extensions.iter();
        let found = all.find(|e| e.first().is_some_and(|id| id.is_oid(&wanted)))?;
        Der::new(found.last()?.content)
    }
}

/// A part of a subject's or an issuer's name.
pub(crate) fn named(name: &Der, arcs: &[u32]) -> Option<String> {
    let wanted = oid(arcs);
    let parts = name.children().into_iter().flat_map(|set| set.children());
    parts.map(|p| p.children()).find_map(|p| match p[..] {
        [id, value] if id.is_oid(&wanted) => Some(value.text()),
        _ => None,
    })
}
