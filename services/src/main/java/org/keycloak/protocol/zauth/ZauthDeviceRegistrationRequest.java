package org.keycloak.protocol.zauth;

public class ZauthDeviceRegistrationRequest {

    private String deviceToken;
    private String serverCode;
    private String correlationId;
    private String mode;
    private String userLabel;
    private String otpCode;
    // TODO: private String publicKey;

    public String getDeviceToken() {
        return deviceToken;
    }

    public void setDeviceToken(String deviceToken) {
        this.deviceToken = deviceToken;
    }

    public String getServerCode() {
        return serverCode;
    }

    public void setServerCode(String serverCode) {
        this.serverCode = serverCode;
    }

    public String getCorrelationId() {
        return correlationId;
    }

    public void setCorrelationId(String correlationId) {
        this.correlationId = correlationId;
    }

    public String getMode() {
        return mode;
    }

    public void setMode(String mode) {
        this.mode = mode;
    }

    public String getUserLabel() {
        return userLabel;
    }

    public void setUserLabel(String userLabel) {
        this.userLabel = userLabel;
    }

    public String getOtpCode() {
        return otpCode;
    }

    public void setOtpCode(String otpCode) {
        this.otpCode = otpCode;
    }


    @Override
    public String toString() {
        return "ZauthDeviceRegistrationRequest{" +
                "deviceToken='" + deviceToken + '\'' +
                ", serverCode='" + serverCode + '\'' +
                ", userId='" + correlationId + '\'' +
                ", otpCode='<hidden>'" +
                '}';
    }
}
