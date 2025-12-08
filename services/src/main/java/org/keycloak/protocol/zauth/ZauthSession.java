package org.keycloak.protocol.zauth;

import java.time.Duration;
import java.time.Instant;

/**
 * A Zauth authentication session.
 */
public class ZauthSession {

    public static final Duration ZAUTH_SESSION_DURATION = Duration.ofMinutes(1);

    private Instant timestamp;
    private Instant expirationTimestamp;
    private String correlationId;
    private String serverCode;

    private String keycloakAuthenticationSessionId;

    /**
     * The timestamp when the OTP code was received.
     */
    private Instant receiveTimestamp;
    /**
     * The OTP code submitted by the client.
     */
    private String receivedOtpCode;
    /**
     * The selected credentials ID submitted by the client.
     */
    private String receivedSelectedCredentialId;


    /** The OTP mode received during authenticator registration. */
    private String receivedMode;

    /** The user label received during authenticator registration. */
    private String receivedUserLabel;

    /**
     * The code was consumed by the authenticator.
     */
    private boolean consumed = false;


    public Instant getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(Instant timestamp) {
        this.timestamp = timestamp;
    }

    public Instant getExpirationTimestamp() {
        return expirationTimestamp;
    }

    public void setExpirationTimestamp(Instant expirationTimestamp) {
        this.expirationTimestamp = expirationTimestamp;
    }


    public String getCorrelationId() {
        return correlationId;
    }

    public void setCorrelationId(String correlationId) {
        this.correlationId = correlationId;
    }

    public String getServerCode() {
        return serverCode;
    }

    public void setServerCode(String serverCode) {
        this.serverCode = serverCode;
    }

    public String getKeycloakAuthenticationSessionId() {
        return keycloakAuthenticationSessionId;
    }

    public void setKeycloakAuthenticationSessionId(String keycloakAuthenticationSessionId) {
        this.keycloakAuthenticationSessionId = keycloakAuthenticationSessionId;
    }

    public Instant getReceiveTimestamp() {
        return receiveTimestamp;
    }

    public void setReceiveTimestamp(Instant receiveTimestamp) {
        this.receiveTimestamp = receiveTimestamp;
    }

    public String getReceivedOtpCode() {
        return receivedOtpCode;
    }

    public void setReceivedOtpCode(String receivedOtpCode) {
        this.receivedOtpCode = receivedOtpCode;
    }

    public String getReceivedSelectedCredentialId() {
        return receivedSelectedCredentialId;
    }

    public void setReceivedSelectedCredentialId(String receivedSelectedCredentialId) {
        this.receivedSelectedCredentialId = receivedSelectedCredentialId;
    }

    public String getReceivedMode() {
        return receivedMode;
    }

    public void setReceivedMode(String receivedMode) {
        this.receivedMode = receivedMode;
    }

    public String getReceivedUserLabel() {
        return receivedUserLabel;
    }

    public void setReceivedUserLabel(String receivedUserLabel) {
        this.receivedUserLabel = receivedUserLabel;
    }

    public boolean isConsumed() {
        return consumed;
    }

    public boolean isExpired() {
        return receiveTimestamp != null && receiveTimestamp.isAfter(expirationTimestamp);
    }

    public void setConsumed(boolean consumed) {
        this.consumed = consumed;
    }

    @Override
    public String toString() {
        return "ZauthSession{" +
                "timestamp=" + timestamp +
                ", expirationTimestamp=" + expirationTimestamp +
                ", serverCode='" + serverCode + '\'' +
                ", correlationId='" + correlationId + '\'' +
                ", keycloakAuthenticationSessionId='" + keycloakAuthenticationSessionId + '\'' +
                (receiveTimestamp == null ? "" : ", receiveTimestamp=" + receiveTimestamp) +
                (receivedOtpCode == null ? "" : ", receivedOtpCode='" + receivedOtpCode + '\'') +
                (receivedSelectedCredentialId == null ? "" : ", receivedSelectedCredentialId='" + receivedSelectedCredentialId + '\'') +
                (receivedMode == null ? "" : ", receivedMode='" + receivedMode + '\'') +
                (receivedUserLabel == null ? "" : ", receivedUserLabel='" + receivedUserLabel + '\'') +
                ", consumed=" + consumed +
                '}';
    }
}
