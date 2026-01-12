package org.keycloak.protocol.zauth;

import io.quarkus.security.UnauthorizedException;
import jakarta.annotation.Nonnull;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import org.jboss.logging.Logger;
import org.jboss.resteasy.reactive.NoCache;
import org.keycloak.credential.OTPCredentialProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.RootAuthenticationSessionModel;
import org.keycloak.utils.StringUtil;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;


@Path("zauth")
public class ZauthEndpoint implements RealmResourceProvider {

    protected static final Logger logger = Logger.getLogger(ZauthEndpoint.class);

//    private Cors cors;

    private final KeycloakSession session;

    public ZauthEndpoint(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return this;
    }

    @Override
    public void close() {
    }

    @Path("register")
    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    @NoCache
    public void registerDevice(ZauthDeviceRegistrationRequest request) {
        logger.tracef("Processing device registration request %s", request);

        if (StringUtil.isBlank(request.getDeviceToken()) || StringUtil.isBlank(request.getServerCode()) ||
                StringUtil.isBlank(request.getOtpCode()) || StringUtil.isBlank(request.getCorrelationId())) {
            logger.tracef("registerDevice: invalid request %s", request);
            throw new BadRequestException();
        }

        RealmModel realm = session.getContext().getRealm();
        ZauthSession zauthSession = getZauthSession(request);
        if (zauthSession == null || zauthSession.isExpired()) {
            logger.tracef("registerDevice: no valid zauthSession in realm %s matching request %s", realm.getName(), request);
            throw new BadRequestException("Invalid Zauth session");
        }
        AuthenticationSessionModel authSession = findAuthenticationSessionModel(realm, zauthSession);
        if (authSession == null) {
            throw new BadRequestException("Invalid authentication session");
        }
        UserModel user = authSession.getAuthenticatedUser();
        if (user == null) {
            logger.tracef("registerDevice: no valid user in realm %s matching request %s", realm.getName(), request);
            throw new UnauthorizedException("Invalid user");
        }

        // user validated, we can submit the data
        zauthSession.setReceivedUserLabel(request.getUserLabel());
        zauthSession.setReceivedOtpCode(request.getOtpCode());

        logger.tracef("registerDevice: zauth enabled for user %s in realm %s by request %s", user.getUsername(), realm.getName(), request);
        authSession.setAuthNote(ZauthUpdateTotp.ZAUTH_REGISTRATION_STATUS, ZauthUpdateTotp.STATUS_READY);

        // TODO: the things should only happen if the OTP credentials were validated - move to ZauthUpdateTotp bottom-half
        // TODO: add these entries to the user GUI
        user.setAttribute(ZauthFirebaseService.ZAUTH_FIREBASE_DEVICE_TOKEN, List.of(request.getDeviceToken()));
        user.setAttribute(ZauthFirebaseService.ZAUTH_SERVER_CODE, List.of(request.getServerCode()));
    }

    @Path("update")
    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    @NoCache
    public void updateDeviceRegistration(ZauthDeviceRegistrationRequest request) {
        logger.tracef("Updating registration request %s", request);

        // we don't need to correlate with a zauth session, so we don't have a correlation id
        if (StringUtil.isBlank(request.getDeviceToken()) || StringUtil.isBlank(request.getServerCode()) ||
                StringUtil.isBlank(request.getOtpCode())) {
            logger.tracef("updateDeviceRegistration: invalid request %s", request);
            throw new BadRequestException();
        }

        RealmModel realm = session.getContext().getRealm();
        UserModel user = getUserForDevice(realm, request.getServerCode());
        if (user == null) {
            logger.tracef("updateDeviceRegistration: no valid user in realm %s matching request %s", realm.getName(), request);
            throw new UnauthorizedException("Invalid user");
        }

        // TODO: implement selectedCredentialsId - field also needed in the request
        if (!validateOTPCredential(request.getOtpCode(), realm, user, null)) {
            logger.tracef("updateDeviceRegistration: credential not validin realm %s matching request %s");
            throw new UnauthorizedException("Invalid credentials");
        }

        user.setAttribute(ZauthFirebaseService.ZAUTH_FIREBASE_DEVICE_TOKEN, List.of(request.getDeviceToken()));
        logger.tracef("updateDeviceRegistration: zauth device token updated for user %s in realm %s by request %s", user.getUsername(), realm.getName(), request);
    }

    /**
     * Handles OTP authentication requests.
     *
     * @return the authorization response.
     * @todo make the correlationId and selectedCredentialsId part of the request body, not the URL
     */
    @Path("verify")
    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    @NoCache
    public void verifyChallengeResponse(@QueryParam("correlationId") @Nonnull String correlationId,
                                        @Nonnull ZauthChallengeResponse challengeResponse) {
        logger.tracef("Verifying zauth with correlation id %s of challenge response %s", correlationId, challengeResponse);

        if (StringUtil.isBlank(challengeResponse.getOtpCode())) {
            throw new BadRequestException("Missing OTP code");
        }

        Instant serverReceiveTimestamp = Instant.now();

        RealmModel realm = session.getContext().getRealm();
        if (realm == null) {
            throw new NotFoundException();
        }
        if (realm.getOTPPolicy() == null) {
            throw new BadRequestException("Invalid OTP policy");
        }
        ZauthSession zauthSession = ZauthSessionManager.getInstance().getSession(correlationId);
        if (zauthSession == null) {
            throw new BadRequestException("Invalid zauth session");
        }

        AuthenticationSessionModel authSession = findAuthenticationSessionModel(realm, zauthSession);
        if (authSession == null) {
            throw new BadRequestException("Invalid authentication session");
        }
        UserModel user = authSession.getAuthenticatedUser();
        if (user == null) {
            throw new UnauthorizedException("Invalid user");
        }

        zauthSession.setReceivedOtpCode(challengeResponse.getOtpCode());
        zauthSession.setReceivedSelectedCredentialId(challengeResponse.getSelectedCredentialId());
        zauthSession.setReceiveTimestamp(serverReceiveTimestamp);

        logger.tracef("verify: zauth succeeded for user %s in realm %s by request %s", user.getUsername(), realm.getName());
        authSession.setAuthNote(ZauthAuthenticator.ZAUTH_VERIFICATION_STATUS, ZauthAuthenticator.STATUS_READY);
    }

    @Path("status")
    @GET
    @Produces(MediaType.APPLICATION_JSON)
    @NoCache
    public Map<String, String> zauthStatus(@QueryParam("correlationId") String correlationId) {
        RealmModel realm = session.getContext().getRealm();
        if (realm == null) {
            throw new NotFoundException();
        }
        if (realm.getOTPPolicy() == null) {
            throw new BadRequestException("Invalid OTP policy");
        }
        ZauthSession zauthSession = ZauthSessionManager.getInstance().getSession(correlationId);
        if (zauthSession == null) {
            // TODO: refresh the QR code if session expires?
            logger.tracef("zauthStatus: no valid zauthSession in realm %s matching correlation ID %s", realm.getName(), correlationId);
            throw new BadRequestException("Invalid Zauth session");
        }
        AuthenticationSessionModel authSession = findAuthenticationSessionModel(realm, zauthSession);
        if (authSession == null) {
            throw new BadRequestException("Invalid authentication session");
        }

        String status = authSession.getAuthNote(ZauthUpdateTotp.ZAUTH_REGISTRATION_STATUS);
        if (status == null)
            status = authSession.getAuthNote(ZauthAuthenticator.ZAUTH_VERIFICATION_STATUS);
        if (status == null)
            return null;

        Map<String, String> result = new HashMap<>();
        result.put("status", status);
        if (zauthSession.getReceivedOtpCode() != null) {
            result.put("otpCode", zauthSession.getReceivedOtpCode());
        }
        if (zauthSession.getReceivedUserLabel() != null) {
            result.put("userLabel", zauthSession.getReceivedUserLabel());
        }
        return result;
    }


    protected AuthenticationSessionModel findAuthenticationSessionModel(RealmModel realm, ZauthSession zauthSession) {
        RootAuthenticationSessionModel rootAuthenticationSession = session.authenticationSessions().getRootAuthenticationSession(realm, zauthSession.getKeycloakAuthenticationSessionId());
        if (rootAuthenticationSession == null) {
            return null;
        }

        String correlationId = zauthSession.getCorrelationId();
        return rootAuthenticationSession.getAuthenticationSessions().values().stream()
                .filter(authenticationSessionModel -> correlationId.equals(authenticationSessionModel.getAuthNote(ZauthAuthenticator.ZAUTH_SESSION_ID)))
                .findFirst()
                .orElse(null);
    }

    protected static ZauthSession getZauthSession(ZauthDeviceRegistrationRequest request) {
        return ZauthSessionManager.getInstance().getSession(request.getCorrelationId());
    }

    protected UserModel getUserForDevice(RealmModel realm, String serverCode) {
        List<UserModel> users = session.users().searchForUserByUserAttributeStream(realm, ZauthFirebaseService.ZAUTH_SERVER_CODE, serverCode)
                .limit(2)
                .collect(Collectors.toList());
        if (users.isEmpty()) {
            return null;
        } else if (users.size() > 1) {
            logger.tracef("found more than one user for device %s", serverCode);
            return null;
        } else {
            return users.get(0);
        }
    }

    protected boolean validateOTPCredential(String otpCode, RealmModel realm, UserModel user, String credentialsId) {
        OTPCredentialProvider otpCredentialProvider = session.getProvider(OTPCredentialProvider.class);
        if (credentialsId == null) {
            OTPCredentialModel otpCredentialModel = otpCredentialProvider.getDefaultCredential(session, realm, user);
            credentialsId = otpCredentialModel == null ? "" : otpCredentialModel.getId();
        }
        return user.credentialManager().isValid(new UserCredentialModel(credentialsId, otpCredentialProvider.getType(), otpCode));
    }
}
