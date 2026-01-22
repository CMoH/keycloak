package org.keycloak.protocol.auth41;

import java.time.Duration;
import java.time.Instant;

/**
 * A Auth41 authentication session.
 */
public class Auth41Session {

    public static final Duration AUTH41_SESSION_DURATION = Duration.ofMinutes(1);

    private Instant timestamp;
    private Instant expirationTimestamp;
    private String realmId;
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
    /** The user label received during authenticator registration. */
    private String receivedUserLabel;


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

    public String getRealmId() {
        return realmId;
    }

    public void setRealmId(String realmId) {
        this.realmId = realmId;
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

    public String getReceivedUserLabel() {
        return receivedUserLabel;
    }

    public void setReceivedUserLabel(String receivedUserLabel) {
        this.receivedUserLabel = receivedUserLabel;
    }

    public boolean isExpired() {
        return receiveTimestamp != null && receiveTimestamp.isAfter(expirationTimestamp);
    }

    @Override
    public String toString() {
        return "Auth41Session{" +
                "timestamp=" + timestamp +
                ", expirationTimestamp=" + expirationTimestamp +
                ", serverCode='" + serverCode + '\'' +
                ", correlationId='" + correlationId + '\'' +
                ", realmId='" + realmId + '\'' +
                ", keycloakAuthenticationSessionId='" + keycloakAuthenticationSessionId + '\'' +
                (receiveTimestamp == null ? "" : ", receiveTimestamp=" + receiveTimestamp) +
                (receivedOtpCode == null ? "" : ", receivedOtpCode='" + receivedOtpCode + '\'') +
                (receivedSelectedCredentialId == null ? "" : ", receivedSelectedCredentialId='" + receivedSelectedCredentialId + '\'') +
                (receivedUserLabel == null ? "" : ", receivedUserLabel='" + receivedUserLabel + '\'') +
                '}';
    }
}
