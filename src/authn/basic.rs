// Copyright © 2024-26 The Johns Hopkins Applied Physics Laboratory LLC.
//
// This program is free software: you can redistribute it and/or
// modify it under the terms of the GNU Affero General Public License,
// version 3, as published by the Free Software Foundation.  If you
// would like to purchase a commercial license for this software, please
// contact APL’s Tech Transfer at 240-592-0817 or
// techtransfer@jhuapl.edu.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public
// License along with this program.  If not, see
// <https://www.gnu.org/licenses/>.

//! Basic credential-matching authenticator.
//!
//! This module provides [`BasicAuthN`], which provides a
//! simple authenticator that matches credentials against a
//! predetermined list of credentials, each of which corresponds to a
//! single principal.
//!
//! *This module is something of a placeholder, and will eventually be
//! replaced by more featureful authenticators.*

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::convert::Infallible;
use std::convert::TryFrom;
use std::convert::TryInto;
use std::fmt::Debug;
use std::fmt::Display;
use std::fmt::Formatter;
use std::hash::Hash;
use std::io::Read;
use std::io::Write;
use std::string::FromUtf8Error;

use constellation_common::config::CreateWithParam;
use constellation_common::error::ErrorScope;
use constellation_common::error::ScopedError;
use constellation_common::net::IPEndpoint;
use constellation_common::net::IPEndpointAddr;
use constellation_common::net::Negotiator;
use constellation_common::net::NegotiatorResult;
use constellation_common::net::NegotiatorStart;
use constellation_common::unix::UnixSocketPath;
use log::debug;
use log::error;
use log::warn;

use crate::authn::AuthNResult;
use crate::authn::BasicAuthNed;
use crate::authn::SessionAuthN;
use crate::config::BasicAuthNConfig;
use crate::config::BasicCredConfig;
use crate::config::UnsafeBasicCredConfig;
use crate::cred::Credentials;
#[cfg(feature = "gssapi")]
use crate::cred::GSSAPICred;
use crate::cred::SSLCred;

/// Simplified credentials matched by [`BasicAuthN`].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum BasicCred {
    /// An IP address credential.
    ///
    /// This is unsafe, and should cause warnings to be emitted
    /// whenever matched.
    IP {
        /// The IP address to match.
        unsafe_addr: IPEndpoint
    },
    /// A Unix socket credential.
    Unix {
        /// The counterparty Unix socket path.
        addr: UnixSocketPath
    },
    /// A TLS session credential.
    SSL {
        /// The TLS session's Subject Name.
        subject_name: Vec<String>,
        /// The inner channel's credentials, if they exist.
        inner: Option<Box<BasicCred>>
    },
    #[cfg(feature = "gssapi")]
    /// A GSSAPI session credential.
    GSSAPI {
        /// The GSSAPI principal name.
        name: String
    }
}

/// Port-matching information for IP addresses.
enum BasicIPMatcher<Prin> {
    /// Match specific ports to principals.
    Ports {
        /// A map from port numbers to principals to be matched.
        ports: HashMap<u16, Prin>
    },
    /// Match all ports to a principal.
    All {
        /// The principal for all ports.
        prin: Prin
    }
}

/// Matching information for TLS credentials
///
/// This provides information for the recursive descent for matching a
/// TLS credential.
enum BasicCredMatcherSSLEntry<Prin>
where
    Prin: Clone + Debug + Display + Eq + Hash {
    /// Match to a principal.
    Prin {
        /// The principal.
        prin: Prin
    },
    /// Recursively descend to another layer of matching.
    Matcher {
        /// The sub-authenticator to use to match the inner channel
        /// credentials.
        matcher: Box<BasicAuthN<Prin>>
    }
}

/// A simple credential-matching authenticator.
///
/// This directly matches harvested credentials against a set of
/// rules, which map specific credentials to a fixed principal.  The
/// set of rules and credentials is static, and there is no way to
/// specific "general" or "template" rules.
///
/// *This authenticator is a placeholder, and will eventually be
/// replaced by more featureful ones.*
///
/// # Type Parameters
///
/// - `Prin`: Type of principals.
///
/// # Usage
///
/// `BasicAuthN` is typically not used directly, but is provided as a
/// type satisfying various trait bounds.  If direct use is needed,
/// the [`CreateWithParam`] instance is used to create a `BasicAuthN`,
/// and the [`Negotiator`] and [`SessionAuthN`] instances are used as
/// its primary API.
pub struct BasicAuthN<Prin>
where
    Prin: Clone + Debug + Display + Eq + Hash {
    /// Matching infomation for IP addresses.
    unsafe_ip: Option<HashMap<IPEndpointAddr, BasicIPMatcher<Prin>>>,
    /// Matching information for Unix sockets credentials.
    unix: Option<HashMap<UnixSocketPath, Prin>>,
    /// Matching information for SSL credentials.
    ssl: Option<HashMap<Vec<String>, BasicCredMatcherSSLEntry<Prin>>>,
    #[cfg(feature = "gssapi")]
    /// Matching information for GSSAPI credentials.
    gssapi: Option<HashMap<String, Prin>>
}

/// Errors that can occur convreting an [`SSLCred`] into a
/// [`BasicCred`].
///
/// # Type Parameters
///
/// - `Inner`: Type of errors converting the inner channel credential.
#[derive(Debug)]
pub enum BasicCredFromSSLError<Inner> {
    /// An error occurred converting the inner channel credential.
    Inner {
        /// The error that occurred converting the inner channel
        /// credential.
        err: Inner
    },
    /// An error occurred accessing the required information.
    SSL {
        /// The `openssl` error that occurred accessing the required
        /// information..
        err: openssl::ssl::Error
    }
}

#[cfg(feature = "gssapi")]
/// Errors that can occur convreting a [`GSSAPICred`] into a
/// [`BasicCred`].
#[derive(Debug)]
pub enum BasicCredGSSAPIError {
    /// An error occurred accessing the required information.
    GSSAPI {
        /// The `libgssapi` error that occurred accessing the required
        /// information..
        err: libgssapi::error::Error
    },
    /// An error occurred converting the principal name to UTF-8.
    UTF8 {
        /// The error that occurred converting the principal name to
        /// UTF-8.
        err: FromUtf8Error
    }
}

/// Errors that can occur creating a [`BasicAuthN`]
#[derive(Debug)]
pub enum BasicAuthNCreateError {
    /// An IP address credential was specified multiple times.
    DuplicateIP {
        /// The duplicate IP address.
        addr: IPEndpointAddr
    },
    /// A Unix socket credential was specified multiple times.
    DuplicateUnix {
        /// The duplicate Unix socket path.
        addr: UnixSocketPath
    },
    /// A TLS credential was specified multiple times.
    DuplicateSSL {
        /// The duplicate subject name.
        subject_name: Vec<String>
    },
    #[cfg(feature = "gssapi")]
    /// A GSSAPI credential was specified multiple times.
    DuplicateGSSAPI {
        /// The duplicate GSSAPI principal.
        name: String
    }
}

/// Errors that can occur while authenticating with a [`BasicAuthN`].
#[derive(Debug)]
pub enum BasicAuthNError<Cred, Into> {
    /// An error occurred obtaining credentials.
    Cred {
        /// The error that occurred obtaining credentials.
        err: Cred
    },
    /// An error occurred converting credentials to [`BasicCred`]s.
    Into {
        /// The error that occurred converting credentials to
        /// [`BasicCred`]s.
        err: Into
    }
}

impl<Prin> Default for BasicAuthN<Prin>
where
    Prin: Clone + Debug + Display + Eq + Hash
{
    #[inline]
    fn default() -> Self {
        BasicAuthN {
            unsafe_ip: None,
            unix: None,
            ssl: None,
            #[cfg(feature = "gssapi")]
            gssapi: None
        }
    }
}

impl<Prin> BasicIPMatcher<Prin>
where
    Prin: Clone + Debug + Display + Eq + Hash
{
    /// Attempt to match an IP address.
    ///
    /// # Parameters
    ///
    /// - `addr`: The [`IPEndpoint`] to match.
    fn match_ip(
        &self,
        addr: &IPEndpoint
    ) -> Option<&Prin> {
        match self {
            BasicIPMatcher::Ports { ports } => match ports.get(&addr.port()) {
                Some(prin) => {
                    warn!(target: "basic-authn-matcher",
                          "authenticating principal {} with unsafe IP address \
                           credential {} (this allows for trivial spoofing \
                           of channel credentials)",
                          prin, addr);

                    Some(prin)
                }
                None => {
                    debug!(target: "basic-authn-matcher",
                           "failed to match IP address {}",
                           addr);

                    None
                }
            },
            BasicIPMatcher::All { prin } => Some(prin)
        }
    }
}

impl<Prin> BasicAuthN<Prin>
where
    Prin: Clone + Debug + Display + Eq + Hash
{
    /// Attempt to match a [`BasicCred`].
    ///
    /// # Parameters
    ///
    /// - `addr`: The [`BasicCred`] to match.
    fn match_cred(
        &self,
        cred: &BasicCred
    ) -> Option<&Prin> {
        match cred {
            // If unsafe options aren't allowed, no such entry will be
            // here.
            BasicCred::IP { unsafe_addr } => {
                self.unsafe_ip.as_ref().and_then(|tab| {
                    tab.get(unsafe_addr.ip_addr())
                        .and_then(|ent| ent.match_ip(unsafe_addr))
                })
            }
            BasicCred::Unix { addr } => self.unix.as_ref().and_then(|tab| {
                let out = tab.get(addr);

                if let Some(prin) = out {
                    debug!(target: "basic-authn-matcher",
                               "matched Unix socket address {} to {}",
                               addr, prin);
                } else {
                    debug!(target: "basic-authn-matcher",
                               "failed to match Unix socket address {}",
                               addr);
                }

                out
            }),
            BasicCred::SSL {
                subject_name,
                inner
            } => self
                .ssl
                .as_ref()
                .and_then(|tab| {
                    let out = tab.get(subject_name);

                    if out.is_none() {
                        debug!(target: "basic-authn-matcher",
                               "failed to match SSL subject name {}",
                               subject_name.join(","));
                    }

                    out
                })
                .and_then(|ent| match ent {
                    BasicCredMatcherSSLEntry::Prin { prin } => {
                        debug!(target: "basic-authn-matcher",
                               "matched SSL subject name {} to {}",
                               subject_name.join(","), prin);

                        Some(prin)
                    }
                    BasicCredMatcherSSLEntry::Matcher { matcher } => {
                        debug!(target: "basic-authn-matcher",
                               "matched SSL subject name {} to further \
                                requirements",
                               subject_name.join(","));

                        inner.as_ref().and_then(|inner| {
                            matcher.match_cred(inner.as_ref())
                        })
                    }
                }),
            #[cfg(feature = "gssapi")]
            BasicCred::GSSAPI { name } => self.gssapi.as_ref().and_then(|tab| {
                let out = tab.get(name);

                if let Some(prin) = out {
                    debug!(target: "basic-authn-matcher",
                               "matched GSSAPI principal {} to {}",
                               name, prin);
                } else {
                    debug!(target: "basic-authn-matcher",
                               "failed to match GSSAPI principal {}",
                               name);
                }

                out
            })
        }
    }

    fn insert_ip(
        &mut self,
        prin: Prin,
        ip: IPEndpointAddr,
        port: Option<u16>,
        size_hint: usize
    ) -> Result<(), BasicAuthNCreateError> {
        match &mut self.unsafe_ip {
            Some(map) => match map.entry(ip.clone()) {
                Entry::Vacant(ent) => {
                    if let Some(port) = port {
                        let mut ports = HashMap::with_capacity(size_hint);

                        if ports.insert(port, prin).is_some() {
                            error!(target: "basic-authn-matcher",
                               "HashMap should not contain any entries")
                        }

                        ent.insert(BasicIPMatcher::Ports { ports: ports });

                        Ok(())
                    } else {
                        ent.insert(BasicIPMatcher::All { prin: prin });

                        Ok(())
                    }
                }
                Entry::Occupied(mut ent) => match ent.get_mut() {
                    BasicIPMatcher::Ports { ports } => {
                        if let Some(port) = port {
                            match ports.entry(port) {
                                Entry::Vacant(ent) => {
                                    ent.insert(prin);

                                    Ok(())
                                }
                                Entry::Occupied(_) => {
                                    Err(BasicAuthNCreateError::DuplicateIP {
                                        addr: ip
                                    })
                                }
                            }
                        } else {
                            Err(BasicAuthNCreateError::DuplicateIP { addr: ip })
                        }
                    }
                    BasicIPMatcher::All { .. } => {
                        Err(BasicAuthNCreateError::DuplicateIP { addr: ip })
                    }
                }
            },
            None => {
                let mut map = HashMap::with_capacity(size_hint);
                let matcher = if let Some(port) = port {
                    let mut ports = HashMap::with_capacity(size_hint);

                    if ports.insert(port, prin).is_some() {
                        error!(target: "basic-authn-matcher",
                               "HashMap should not contain any entries")
                    }

                    BasicIPMatcher::Ports { ports: ports }
                } else {
                    BasicIPMatcher::All { prin: prin }
                };

                if map.insert(ip, matcher).is_some() {
                    error!(target: "basic-authn-matcher",
                       "HashMap should not contain any entries")
                }

                self.unsafe_ip = Some(map);

                Ok(())
            }
        }
    }

    fn insert(
        &mut self,
        cred: BasicCredConfig,
        prin: Prin,
        size_hint: usize,
        allow_unsafe_opts: bool
    ) -> Result<(), BasicAuthNCreateError> {
        match cred {
            BasicCredConfig::Unsafe {
                unsafe_cred: UnsafeBasicCredConfig::IP { unsafe_ip }
            } => {
                let (unsafe_ip, port) = unsafe_ip.take();
                let unsafe_ip = IPEndpointAddr::from(unsafe_ip);

                if allow_unsafe_opts {
                    warn!(target: "basic-authn-matcher",
                      "unsafe IP address credential for principal {} (this \
                       allows for trivial spoofing of channel credentials)",
                      prin);

                    self.insert_ip(prin, unsafe_ip, port, size_hint)?
                } else {
                    warn!(target: "basic-authn-matcher",
                      "ignoring unsafe IP address credential because unsafe \
                       features have not been enabled")
                }
            }
            BasicCredConfig::Unsafe {
                unsafe_cred: UnsafeBasicCredConfig::SOCKS5 { unsafe_ip }
            } => {
                let (unsafe_ip, port) = unsafe_ip.take();

                if allow_unsafe_opts {
                    warn!(target: "basic-authn-matcher",
                      "unsafe IP address credential for principal {} (this \
                       allows for trivial spoofing of channel credentials)",
                      prin);

                    self.insert_ip(prin, unsafe_ip, port, size_hint)?
                } else {
                    warn!(target: "basic-authn-matcher",
                      "ignoring unsafe IP address credential because unsafe \
                       features have not been enabled")
                }
            }
            BasicCredConfig::Unix { unix } => {
                let addr = UnixSocketPath::from(unix);

                match &mut self.unix {
                    Some(map) => {
                        if map.insert(addr.clone(), prin).is_some() {
                            return Err(BasicAuthNCreateError::DuplicateUnix {
                                addr: addr
                            });
                        }
                    }
                    None => {
                        let mut map = HashMap::with_capacity(size_hint);

                        if map.insert(addr, prin).is_some() {
                            error!(target: "basic-authn-matcher",
                                   "HashMap should not contain any entries")
                        }

                        self.unix = Some(map);
                    }
                }
            }
            BasicCredConfig::SSL { ssl } => {
                let (subject_name, inner) = ssl.take();
                let ent = match inner {
                    Some(inner) => {
                        let mut matcher = Self::default();

                        matcher.insert(
                            inner,
                            prin,
                            size_hint,
                            allow_unsafe_opts
                        )?;

                        BasicCredMatcherSSLEntry::Matcher {
                            matcher: Box::new(matcher)
                        }
                    }
                    None => BasicCredMatcherSSLEntry::Prin { prin: prin }
                };

                match &mut self.ssl {
                    Some(map) => {
                        if map.insert(subject_name.clone(), ent).is_some() {
                            return Err(BasicAuthNCreateError::DuplicateSSL {
                                subject_name: subject_name
                            });
                        }
                    }
                    None => {
                        let mut map = HashMap::with_capacity(size_hint);

                        if map.insert(subject_name, ent).is_some() {
                            error!(target: "basic-authn-matcher",
                                   "HashMap should not contain any entries")
                        }

                        self.ssl = Some(map);
                    }
                }
            }
            #[cfg(feature = "gssapi")]
            BasicCredConfig::GSSAPI { gssapi } => {
                let name = gssapi.take();

                match &mut self.gssapi {
                    Some(map) => {
                        if map.insert(name.clone(), prin).is_some() {
                            return Err(
                                BasicAuthNCreateError::DuplicateGSSAPI {
                                    name: name
                                }
                            );
                        }
                    }
                    None => {
                        let mut map = HashMap::with_capacity(size_hint);

                        if map.insert(name, prin).is_some() {
                            error!(target: "basic-authn-matcher",
                                   "HashMap should not contain any entries")
                        }

                        self.gssapi = Some(map);
                    }
                }
            }
        }

        Ok(())
    }

    fn shrink_to_fit(&mut self) {
        if let Some(unsafe_ip) = &mut self.unsafe_ip {
            unsafe_ip.shrink_to_fit();
        }

        if let Some(unix) = &mut self.unix {
            unix.shrink_to_fit();
        }

        if let Some(ssl) = &mut self.ssl {
            ssl.shrink_to_fit();

            for ent in ssl.values_mut() {
                if let BasicCredMatcherSSLEntry::Matcher { matcher } = ent {
                    matcher.shrink_to_fit()
                }
            }
        }

        #[cfg(feature = "gssapi")]
        if let Some(gssapi) = &mut self.gssapi {
            gssapi.shrink_to_fit();
        }
    }
}

impl<Prin> CreateWithParam<bool> for BasicAuthN<Prin>
where
    Prin: Clone + Debug + Display + Eq + Hash
{
    type Config = BasicAuthNConfig<Prin>;
    type CreateError = BasicAuthNCreateError;

    fn create(
        config: Self::Config,
        allow_unsafe_opts: bool
    ) -> Result<Self, Self::CreateError> {
        let (rules, unsafe_opts) = config.take();
        let allow_unsafe_creds = if unsafe_opts.allow_ip_addr_creds() {
            if allow_unsafe_opts {
                warn!(target: "basic-authn",
                      "unsafe option allow-ip-addr-creds enabled for basic \
                       authenticator (this allows for trivial spoofing of \
                       channel credentials)");

                true
            } else {
                warn!(target: "basic-authn",
                      "ignoring unsafe configuration option \
                       allow-ip-addr-creds because unsafe features have not \
                       been enabled");

                false
            }
        } else {
            false
        };
        let nrules = rules.len();
        let mut matcher = Self::default();

        for rule in rules {
            let (prin, cred) = rule.take();

            matcher.insert(cred, prin, nrules, allow_unsafe_creds)?;
        }

        matcher.shrink_to_fit();

        Ok(matcher)
    }
}

impl<Flow, Prin> Negotiator<AuthNResult<BasicAuthNed<Prin, Flow>, Flow>>
    for BasicAuthN<Prin>
where
    Prin: Clone + Debug + Display + Eq + Hash,
    Flow: Credentials + Read + Write,
    Flow::Cred: TryInto<BasicCred>
{
    type NegotiateError = Infallible;
    type Pending = Infallible;
    type State = AuthNResult<BasicAuthNed<Prin, Flow>, Flow>;

    #[inline]
    fn negotiate(
        &self,
        state: AuthNResult<BasicAuthNed<Prin, Flow>, Flow>
    ) -> Result<
        NegotiatorResult<
            AuthNResult<BasicAuthNed<Prin, Flow>, Flow>,
            Self::Pending
        >,
        Self::NegotiateError
    > {
        Ok(NegotiatorResult::Complete(state))
    }

    #[inline]
    fn complete_negotiate(
        &self,
        _err: Infallible
    ) -> Result<
        NegotiatorResult<
            AuthNResult<BasicAuthNed<Prin, Flow>, Flow>,
            Self::Pending
        >,
        Self::NegotiateError
    > {
        panic!("This should never be called!")
    }
}

impl<Flow, Prin>
    NegotiatorStart<AuthNResult<BasicAuthNed<Prin, Flow>, Flow>, Flow>
    for BasicAuthN<Prin>
where
    Prin: Clone + Debug + Display + Eq + Hash,
    Flow: Credentials + Read + Write,
    Flow::Cred: TryInto<BasicCred>,
    Flow::CredError: ScopedError,
    <Flow::Cred as TryInto<BasicCred>>::Error: Debug + Display + ScopedError
{
    type Param = ();
    type StartError = BasicAuthNError<
        Flow::CredError,
        <Flow::Cred as TryInto<BasicCred>>::Error
    >;

    #[inline]
    fn start(
        &self,
        _param: &(),
        stream: Flow
    ) -> Result<AuthNResult<BasicAuthNed<Prin, Flow>, Flow>, Self::StartError>
    {
        if let Some(creds) = stream
            .creds()
            .map_err(|err| BasicAuthNError::Cred { err: err })?
        {
            let creds = creds
                .try_into()
                .map_err(|err| BasicAuthNError::Into { err: err })?;

            debug!(target: "basic-authn",
                   "authenticating with credentials: {}", creds);

            match self.match_cred(&creds) {
                Some(prin) => {
                    let authned = BasicAuthNed::new(prin.clone(), stream);

                    Ok(AuthNResult::Accept(authned))
                }
                None => Ok(AuthNResult::Reject(stream))
            }
        } else {
            debug!(target: "basic-authn",
                   "authentication with no credentials");

            Ok(AuthNResult::Reject(stream))
        }
    }
}

impl<Flow, Prin> SessionAuthN<Flow> for BasicAuthN<Prin>
where
    Prin: Clone + Debug + Display + Eq + Hash,
    Flow: Credentials + Read + Write,
    Flow::Cred: TryInto<BasicCred>,
    Flow::CredError: ScopedError,
    <Flow::Cred as TryInto<BasicCred>>::Error: Debug + Display + ScopedError
{
    type AuthNSession = BasicAuthNed<Prin, Flow>;
    type Prin = Prin;
}

#[cfg(feature = "gssapi")]
impl TryFrom<GSSAPICred> for BasicCred {
    type Error = BasicCredGSSAPIError;

    fn try_from(val: GSSAPICred) -> Result<Self, Self::Error> {
        let name = val
            .src_name()
            .display_name()
            .map_err(|err| BasicCredGSSAPIError::GSSAPI { err: err })?;
        let name = String::from_utf8(name.to_vec())
            .map_err(|err| BasicCredGSSAPIError::UTF8 { err: err })?;

        Ok(BasicCred::GSSAPI { name: name })
    }
}

impl<Cred> TryFrom<SSLCred<Cred>> for BasicCred
where
    BasicCred: TryFrom<Cred>
{
    type Error = BasicCredFromSSLError<<BasicCred as TryFrom<Cred>>::Error>;

    fn try_from(val: SSLCred<Cred>) -> Result<Self, Self::Error> {
        let (inner, _, cert, _, _) = val.take();
        let inner = inner
            .map(BasicCred::try_from)
            .transpose()
            .map_err(|err| BasicCredFromSSLError::Inner { err: err })?
            .map(Box::new);
        let subject_name: Result<Vec<String>, openssl::ssl::Error> = cert
            .subject_name()
            .entries()
            .map(|ent| {
                ent.data().to_string().map_err(openssl::ssl::Error::from)
            })
            .collect();
        let subject_name = subject_name
            .map_err(|err| BasicCredFromSSLError::SSL { err: err })?;

        Ok(BasicCred::SSL {
            subject_name: subject_name,
            inner: inner
        })
    }
}

impl<Inner> ScopedError for BasicCredFromSSLError<Inner>
where
    Inner: ScopedError
{
    fn scope(&self) -> ErrorScope {
        match self {
            BasicCredFromSSLError::Inner { err } => err.scope(),
            BasicCredFromSSLError::SSL { .. } => ErrorScope::Unrecoverable
        }
    }
}

impl<Cred, Into> ScopedError for BasicAuthNError<Cred, Into>
where
    Cred: ScopedError,
    Into: ScopedError
{
    fn scope(&self) -> ErrorScope {
        match self {
            BasicAuthNError::Cred { err } => err.scope(),
            BasicAuthNError::Into { err } => err.scope()
        }
    }
}

#[cfg(feature = "gssapi")]
impl Display for BasicCredGSSAPIError {
    fn fmt(
        &self,
        f: &mut Formatter<'_>
    ) -> Result<(), std::fmt::Error> {
        match self {
            BasicCredGSSAPIError::GSSAPI { err } => write!(f, "{}", err),
            BasicCredGSSAPIError::UTF8 { err } => write!(f, "{}", err)
        }
    }
}

impl<Cred, Into> Display for BasicAuthNError<Cred, Into>
where
    Cred: Display,
    Into: Display
{
    fn fmt(
        &self,
        f: &mut Formatter<'_>
    ) -> Result<(), std::fmt::Error> {
        match self {
            BasicAuthNError::Cred { err } => err.fmt(f),
            BasicAuthNError::Into { err } => err.fmt(f)
        }
    }
}

impl<Inner> Display for BasicCredFromSSLError<Inner>
where
    Inner: Display
{
    fn fmt(
        &self,
        f: &mut Formatter<'_>
    ) -> Result<(), std::fmt::Error> {
        match self {
            BasicCredFromSSLError::Inner { err } => err.fmt(f),
            BasicCredFromSSLError::SSL { err } => write!(f, "{}", err)
        }
    }
}

impl Display for BasicCred {
    fn fmt(
        &self,
        f: &mut Formatter<'_>
    ) -> Result<(), std::fmt::Error> {
        match self {
            BasicCred::IP { unsafe_addr } => write!(f, "ip://{}", unsafe_addr),
            BasicCred::Unix { addr } => write!(f, "unix://{}", addr),
            BasicCred::SSL {
                subject_name,
                inner: Some(inner)
            } => {
                write!(f, "ssl({}, {})", inner, subject_name.join(","))
            }
            BasicCred::SSL {
                subject_name,
                inner: None
            } => {
                write!(f, "ssl({})", subject_name.join(","))
            }
            #[cfg(feature = "gssapi")]
            BasicCred::GSSAPI { name } => write!(f, "gssapi({})", name)
        }
    }
}

impl Display for BasicAuthNCreateError {
    fn fmt(
        &self,
        f: &mut Formatter<'_>
    ) -> Result<(), std::fmt::Error> {
        match self {
            BasicAuthNCreateError::DuplicateIP { addr } => {
                write!(f, "duplicate IP address credential: {}", addr)
            }
            BasicAuthNCreateError::DuplicateUnix { addr } => {
                write!(f, "duplicate unix socket credential: {}", addr)
            }
            BasicAuthNCreateError::DuplicateSSL { subject_name } => {
                write!(
                    f,
                    "duplicate SSL credential: {}",
                    subject_name.join(",")
                )
            }
            #[cfg(feature = "gssapi")]
            BasicAuthNCreateError::DuplicateGSSAPI { name } => {
                write!(f, "duplicate GSSAPI credential: {}", name)
            }
        }
    }
}
