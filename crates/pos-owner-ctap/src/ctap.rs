use pos_owner_bridge::{BridgeError, LifecycleCode};

use crate::cbor::{decode, Value, Writer};
use crate::hid::{Channel, CMD_CBOR, MAX_MESSAGE_BYTES};
use crate::info::{check, Capabilities};
use crate::pin::{Point, PROTOCOL};

pub const RP_ID: &str = "localhost";

pub const MAKE_CREDENTIAL: u8 = 0x01;
pub const GET_ASSERTION: u8 = 0x02;
pub const GET_INFO: u8 = 0x04;
pub const CLIENT_PIN: u8 = 0x06;

pub const GET_PIN_RETRIES: u64 = 0x01;
pub const GET_KEY_AGREEMENT: u64 = 0x02;
pub const GET_TOKEN_USING_UV: u64 = 0x06;
pub const GET_UV_RETRIES: u64 = 0x07;
pub const GET_TOKEN_USING_PIN: u64 = 0x09;

pub const PERMISSION_MAKE_CREDENTIAL: u64 = 0x01;
pub const PERMISSION_GET_ASSERTION: u64 = 0x02;

pub const STATUS_OK: u8 = 0x00;
pub const STATUS_PIN_BLOCKED: u8 = 0x32;
pub const STATUS_PIN_AUTH_BLOCKED: u8 = 0x34;
pub const STATUS_UV_BLOCKED: u8 = 0x3c;

const CLIENT_FAILED: BridgeError = BridgeError::Lifecycle(LifecycleCode::ClientFailed);

pub(crate) fn cose_key(writer: &mut Writer, point: &Point) {
    writer
        .map(5)
        .unsigned(1)
        .unsigned(2)
        .unsigned(3)
        .negative(24)
        .negative(0)
        .unsigned(1)
        .negative(1)
        .bytes(&point.x)
        .negative(2)
        .bytes(&point.y);
}

pub(crate) fn cose_point(key: &Value<'_>) -> Option<Point> {
    let coordinate = |label| {
        key.get(&Value::Negative(label))
            .and_then(Value::bytes)
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
    };
    Some(Point {
        x: coordinate(1)?,
        y: coordinate(2)?,
    })
}

pub struct Reply {
    pub status: u8,
    pub body: Vec<u8>,
}

impl Reply {
    /// # Errors
    /// Returns `Lifecycle(ClientFailed)` for any non-success status.
    pub fn success(self) -> Result<Vec<u8>, BridgeError> {
        if self.status == STATUS_OK {
            Ok(self.body)
        } else {
            Err(CLIENT_FAILED)
        }
    }
}

pub struct HmacSecretInput<'a> {
    pub platform: &'a Point,
    pub salt_enc: &'a [u8],
    pub salt_auth: &'a [u8],
}

pub struct AssertionRequest<'a> {
    pub client_data_hash: &'a [u8; 32],
    pub credential_id: &'a [u8],
    pub hmac_secret: HmacSecretInput<'a>,
    pub pin_uv_auth_param: &'a [u8; 32],
}

pub struct Session<'a> {
    channel: Channel<'a>,
    limit: usize,
}

impl<'a> Session<'a> {
    #[must_use]
    pub const fn new(channel: Channel<'a>) -> Self {
        Self {
            channel,
            limit: MAX_MESSAGE_BYTES,
        }
    }

    /// # Errors
    /// Returns the channel failure, or `Lifecycle(ClientFailed)` for an empty reply.
    pub fn command(&mut self, command: u8, parameters: &[u8]) -> Result<Reply, BridgeError> {
        let mut message = Vec::with_capacity(parameters.len() + 1);
        message.push(command);
        message.extend_from_slice(parameters);
        let reply = self.channel.transact(CMD_CBOR, &message, self.limit)?;
        let (status, body) = reply.split_first().ok_or(CLIENT_FAILED)?;
        Ok(Reply {
            status: *status,
            body: body.to_vec(),
        })
    }

    /// # Errors
    /// Returns `Unavailable(PrfUnsupported)` if capability checks fail, or
    /// `Lifecycle(ClientFailed)` for a failed or malformed reply.
    pub fn info(&mut self) -> Result<Capabilities, BridgeError> {
        let body = self.command(GET_INFO, &[])?.success()?;
        let capabilities = decode(&body)
            .ok_or(CLIENT_FAILED)
            .and_then(|info| check(&info))?;
        self.limit = capabilities.max_message;
        Ok(capabilities)
    }

    fn client_pin(&mut self, encoded: &[u8]) -> Result<Reply, BridgeError> {
        self.command(CLIENT_PIN, encoded)
    }

    fn retries(&mut self, sub_command: u64, key: u64) -> Result<u64, BridgeError> {
        let request = Writer::default()
            .map(1)
            .unsigned(2)
            .unsigned(sub_command)
            .finish();
        let body = self.client_pin(&request)?.success()?;
        decode(&body)
            .and_then(|reply| reply.int(key).and_then(Value::unsigned))
            .ok_or(CLIENT_FAILED)
    }

    /// # Errors
    /// Returns `Lifecycle(ClientFailed)` for a failed or malformed reply.
    pub fn pin_retries(&mut self) -> Result<u64, BridgeError> {
        self.retries(GET_PIN_RETRIES, 0x03)
    }

    /// # Errors
    /// Returns `Lifecycle(ClientFailed)` for a failed or malformed reply.
    pub fn uv_retries(&mut self) -> Result<u64, BridgeError> {
        self.retries(GET_UV_RETRIES, 0x05)
    }

    /// # Errors
    /// Returns `Lifecycle(ClientFailed)` for a failed or malformed reply.
    pub fn key_agreement(&mut self) -> Result<Point, BridgeError> {
        let request = Writer::default()
            .map(2)
            .unsigned(1)
            .unsigned(PROTOCOL)
            .unsigned(2)
            .unsigned(GET_KEY_AGREEMENT)
            .finish();
        let body = self.client_pin(&request)?.success()?;
        decode(&body)
            .and_then(|reply| reply.int(1).and_then(cose_point))
            .ok_or(CLIENT_FAILED)
    }

    /// # Errors
    /// Returns the channel failure; the caller inspects the returned status.
    pub fn token(
        &mut self,
        platform: &Point,
        pin_hash_enc: Option<&[u8]>,
        permission: u64,
    ) -> Result<Reply, BridgeError> {
        let mut writer = Writer::default();
        let sub_command = pin_hash_enc.map_or(GET_TOKEN_USING_UV, |_| GET_TOKEN_USING_PIN);
        writer
            .map(if pin_hash_enc.is_some() { 6 } else { 5 })
            .unsigned(1)
            .unsigned(PROTOCOL)
            .unsigned(2)
            .unsigned(sub_command)
            .unsigned(3);
        cose_key(&mut writer, platform);
        if let Some(pin_hash_enc) = pin_hash_enc {
            writer.unsigned(6).bytes(pin_hash_enc);
        }
        writer
            .unsigned(9)
            .unsigned(permission)
            .unsigned(10)
            .text(RP_ID);
        self.client_pin(&writer.finish())
    }

    /// # Errors
    /// Returns `Lifecycle(ClientFailed)` for a failed reply.
    pub fn make_credential(
        &mut self,
        client_data_hash: &[u8; 32],
        user_id: &[u8; 32],
        pin_uv_auth_param: &[u8; 32],
    ) -> Result<Vec<u8>, BridgeError> {
        let request = Writer::default()
            .map(8)
            .unsigned(1)
            .bytes(client_data_hash)
            .unsigned(2)
            .map(1)
            .text("id")
            .text(RP_ID)
            .unsigned(3)
            .map(1)
            .text("id")
            .bytes(user_id)
            .unsigned(4)
            .array(1)
            .map(2)
            .text("alg")
            .negative(6)
            .text("type")
            .text("public-key")
            .unsigned(6)
            .map(1)
            .text("hmac-secret")
            .boolean(true)
            .unsigned(7)
            .map(1)
            .text("rk")
            .boolean(false)
            .unsigned(8)
            .bytes(pin_uv_auth_param)
            .unsigned(9)
            .unsigned(PROTOCOL)
            .finish();
        self.command(MAKE_CREDENTIAL, &request)?.success()
    }

    /// # Errors
    /// Returns `Lifecycle(ClientFailed)` for a failed reply.
    pub fn get_assertion(
        &mut self,
        request: &AssertionRequest<'_>,
    ) -> Result<Vec<u8>, BridgeError> {
        let mut writer = Writer::default();
        writer
            .map(6)
            .unsigned(1)
            .text(RP_ID)
            .unsigned(2)
            .bytes(request.client_data_hash)
            .unsigned(3)
            .array(1)
            .map(2)
            .text("id")
            .bytes(request.credential_id)
            .text("type")
            .text("public-key")
            .unsigned(4)
            .map(1)
            .text("hmac-secret")
            .map(4)
            .unsigned(1);
        cose_key(&mut writer, request.hmac_secret.platform);
        writer
            .unsigned(2)
            .bytes(request.hmac_secret.salt_enc)
            .unsigned(3)
            .bytes(request.hmac_secret.salt_auth)
            .unsigned(4)
            .unsigned(PROTOCOL)
            .unsigned(6)
            .bytes(request.pin_uv_auth_param)
            .unsigned(7)
            .unsigned(PROTOCOL);
        self.command(GET_ASSERTION, &writer.finish())?.success()
    }
}
