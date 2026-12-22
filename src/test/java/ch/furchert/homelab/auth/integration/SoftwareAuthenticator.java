package ch.furchert.homelab.auth.integration;

import tools.jackson.databind.JsonNode;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * An authenticator and browser in plain JDK code (#108): takes the options JSON the server sends and answers with
 * the JSON {@code navigator.credentials} would return, attestation "none". Writes its own CBOR on purpose, so a
 * passing ceremony does not depend on the library under test for both sides.
 */
final class SoftwareAuthenticator {

    enum Algorithm { ES256, EDDSA, RS256 }

    private static final int USER_PRESENT = 0x01;
    private static final int USER_VERIFIED = 0x04;
    private static final int ATTESTED_CREDENTIAL_DATA = 0x40;

    private final Algorithm algorithm;
    private final byte[] credentialId;
    private final KeyPair keyPair;
    private int counter;

    /** What the "browser" reports; tests change these to produce ceremonies the server must refuse. */
    String origin;
    String rpIdOverride;
    boolean userVerified = true;
    /** Many synchronised passkeys report 0 forever, so the counter cannot reveal a repeated answer. */
    boolean counterStaysZero;

    SoftwareAuthenticator(Algorithm algorithm, String origin) {
        this(algorithm, origin, randomBytes(32));
    }

    private SoftwareAuthenticator(Algorithm algorithm, String origin, byte[] credentialId) {
        this.algorithm = algorithm;
        this.origin = origin;
        this.credentialId = credentialId;
        this.keyPair = generate(algorithm);
    }

    /** Same credential id, different key: its assertions carry a wrong signature. */
    SoftwareAuthenticator withOtherKey() {
        SoftwareAuthenticator other = new SoftwareAuthenticator(algorithm, origin, credentialId);
        other.counter = counter;
        return other;
    }

    /** {@code navigator.credentials.create()}. */
    String create(JsonNode options) {
        String rpId = options.get("rp").get("id").asString();
        byte[] attestedCredentialData = concat(new byte[16],
                ByteBuffer.allocate(2).putShort((short) credentialId.length).array(), credentialId, coseKey());
        byte[] attestationObject = concat(cborHead(5, 3),
                cborText("fmt"), cborText("none"),
                cborText("attStmt"), cborHead(5, 0),
                cborText("authData"), cborBytes(authenticatorData(rpId, ATTESTED_CREDENTIAL_DATA, attestedCredentialData)));
        return """
                {"id":"%1$s","rawId":"%1$s","type":"public-key","clientExtensionResults":{},"response":{
                 "clientDataJSON":"%2$s","attestationObject":"%3$s","transports":["internal"]}}"""
                .formatted(base64Url(credentialId), base64Url(clientData("webauthn.create", options)),
                        base64Url(attestationObject));
    }

    /** {@code navigator.credentials.get()}. */
    String get(JsonNode options) {
        byte[] authenticatorData = authenticatorData(options.get("rpId").asString(), 0, new byte[0]);
        byte[] clientData = clientData("webauthn.get", options);
        byte[] signature = sign(concat(authenticatorData, sha256(clientData)));
        return """
                {"id":"%1$s","rawId":"%1$s","type":"public-key","clientExtensionResults":{},"response":{
                 "clientDataJSON":"%2$s","authenticatorData":"%3$s","signature":"%4$s"}}"""
                .formatted(base64Url(credentialId), base64Url(clientData), base64Url(authenticatorData),
                        base64Url(signature));
    }

    private byte[] clientData(String type, JsonNode options) {
        return "{\"type\":\"%s\",\"challenge\":\"%s\",\"origin\":\"%s\",\"crossOrigin\":false}"
                .formatted(type, options.get("challenge").asString(), origin).getBytes(StandardCharsets.UTF_8);
    }

    private byte[] authenticatorData(String rpId, int extraFlags, byte[] attestedCredentialData) {
        int flags = USER_PRESENT | (userVerified ? USER_VERIFIED : 0) | extraFlags;
        byte[] rpIdHash = sha256((rpIdOverride != null ? rpIdOverride : rpId).getBytes(StandardCharsets.UTF_8));
        return concat(rpIdHash, new byte[] {(byte) flags}, ByteBuffer.allocate(4).putInt(counterStaysZero ? 0 : ++counter).array(),
                attestedCredentialData);
    }

    /** COSE_Key (RFC 9053): kty (1), alg (3) and the key parameters. */
    private byte[] coseKey() {
        return switch (algorithm) {
            case ES256 -> {
                ECPublicKey key = (ECPublicKey) keyPair.getPublic();
                yield concat(cborHead(5, 5), cborInt(1), cborInt(2), cborInt(3), cborInt(-7), cborInt(-1), cborInt(1),
                        cborInt(-2), cborBytes(unsigned(key.getW().getAffineX(), 32)),
                        cborInt(-3), cborBytes(unsigned(key.getW().getAffineY(), 32)));
            }
            case EDDSA -> {
                byte[] spki = keyPair.getPublic().getEncoded();
                yield concat(cborHead(5, 4), cborInt(1), cborInt(1), cborInt(3), cborInt(-8), cborInt(-1), cborInt(6),
                        cborInt(-2), cborBytes(Arrays.copyOfRange(spki, spki.length - 32, spki.length)));
            }
            case RS256 -> {
                RSAPublicKey key = (RSAPublicKey) keyPair.getPublic();
                yield concat(cborHead(5, 4), cborInt(1), cborInt(3), cborInt(3), cborInt(-257),
                        cborInt(-1), cborBytes(unsigned(key.getModulus(), 256)),
                        cborInt(-2), cborBytes(unsigned(key.getPublicExponent(), 3)));
            }
        };
    }

    private byte[] sign(byte[] data) {
        try {
            Signature signature = Signature.getInstance(switch (algorithm) {
                case ES256 -> "SHA256withECDSA";
                case EDDSA -> "Ed25519";
                case RS256 -> "SHA256withRSA";
            });
            signature.initSign(keyPair.getPrivate());
            signature.update(data);
            return signature.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static KeyPair generate(Algorithm algorithm) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(switch (algorithm) {
                case ES256 -> "EC";
                case EDDSA -> "Ed25519";
                case RS256 -> "RSA";
            });
            if (algorithm == Algorithm.ES256) {
                generator.initialize(new ECGenParameterSpec("secp256r1"));
            } else if (algorithm == Algorithm.RS256) {
                generator.initialize(2048);
            }
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- CBOR (RFC 8949), only what the structures above need ----

    private static byte[] cborHead(int majorType, int value) {
        int type = majorType << 5;
        if (value < 24) {
            return new byte[] {(byte) (type | value)};
        }
        if (value < 0x100) {
            return new byte[] {(byte) (type | 24), (byte) value};
        }
        return new byte[] {(byte) (type | 25), (byte) (value >> 8), (byte) value};
    }

    private static byte[] cborInt(int value) {
        return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
    }

    private static byte[] cborBytes(byte[] value) {
        return concat(cborHead(2, value.length), value);
    }

    private static byte[] cborText(String value) {
        byte[] utf8 = value.getBytes(StandardCharsets.UTF_8);
        return concat(cborHead(3, utf8.length), utf8);
    }

    private static byte[] unsigned(BigInteger value, int length) {
        byte[] bytes = value.toByteArray();
        byte[] result = new byte[length];
        int count = Math.min(bytes.length, length);
        System.arraycopy(bytes, bytes.length - count, result, length - count, count);
        return result;
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    private static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
