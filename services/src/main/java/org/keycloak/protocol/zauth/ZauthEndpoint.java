package org.keycloak.protocol.zauth;

import jakarta.annotation.Nonnull;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.common.util.CollectionUtil;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OTPPolicy;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.models.utils.CredentialValidation;
import org.keycloak.protocol.oidc.utils.AuthorizeClientUtil;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.RootAuthenticationSessionModel;

import java.time.Instant;
import java.util.List;
import java.util.Objects;


//@Path("/realms/{realmName}/zauth")   // <-- path computed by ZauthEndpointFactory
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
    public Response registerDevice(ZauthDeviceRegistrationRequest request) {
        logger.tracef("Processing device registration request %s", request);

        RealmModel realm = session.getContext().getRealm();
        ZauthSession zauthSession = getZauthSession(request);
        if (zauthSession == null || zauthSession.isExpired()) {
            logger.tracef("updateDeviceRegistration: no valid zauthSession in realm %s matching request %s", realm.getName(), request);
            return Response.status(Response.Status.SERVICE_UNAVAILABLE).build();
        }
        UserModel user = getAuthenticatedUser(realm, zauthSession);
        if (user == null) {
            logger.tracef("registerDevice: no valid user in realm %s matching request %s", realm.getName(), request);
            return Response.status(Response.Status.UNAUTHORIZED).build();
        }

        zauthSession.setReceivedMode(request.getMode());
        zauthSession.setReceivedUserLabel(request.getUserLabel());

        EventBuilder eventBuilder = new EventBuilder(realm, session);
        AuthenticationProcessor processor = AuthorizeClientUtil.getAuthenticationProcessor(session, eventBuilder);
        processor.authenticate().close(); // TODO: check that this triggers org.keycloak.protocol.zauth.ZauthUpdateTotp.processAction

        // TODO: move to ZauthUpdateTotp processAction()
        user.setAttribute(ZauthFirebaseService.ZAUTH_FIREBASE_DEVICE_TOKEN, List.of(request.getDeviceToken()));
        user.setAttribute(ZauthFirebaseService.ZAUTH_SERVER_CODE, List.of(request.getServerCode()));

        logger.tracef("registerDevice: zauth enabled for user %s in realm %s by request %s", user.getUsername(), realm.getName(), request);

        return Response.noContent().build();
    }

    @Path("update")
    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response updateDeviceRegistration(ZauthDeviceRegistrationRequest request) {
        logger.tracef("Updating registration request %s", request);

        RealmModel realm = session.getContext().getRealm();
        ZauthSession zauthSession = getZauthSession(request);
        if (zauthSession == null || zauthSession.isExpired()) {
            logger.tracef("updateDeviceRegistration: no valid zauthSession in realm %s matching request %s", realm.getName(), request);
            return Response.status(Response.Status.SERVICE_UNAVAILABLE).build();
        }
        UserModel user = getAuthenticatedUser(realm, zauthSession);
        if (user == null) {
            logger.tracef("updateDeviceRegistration: no valid user in realm %s matching request %s", realm.getName(), request);
            return Response.status(Response.Status.UNAUTHORIZED).build();
        }

        List<String> serverCodes = user.getAttributes().get(ZauthFirebaseService.ZAUTH_SERVER_CODE);
        if (CollectionUtil.isEmpty(serverCodes) || !Objects.equals(serverCodes.get(0), request.getServerCode())) {
            logger.tracef("updateDeviceRegistration: user %s in realm %s does not match server code in request %s",
                    user.getUsername(), realm.getName(), realm.getName(), request);
            return Response.status(Response.Status.SERVICE_UNAVAILABLE).build();
        }

        EventBuilder eventBuilder = new EventBuilder(realm, session);
        AuthenticationProcessor processor = AuthorizeClientUtil.getAuthenticationProcessor(session, eventBuilder);
        processor.authenticate().close(); // TODO: check that this triggers org.keycloak.protocol.zauth.ZauthUpdateTotp.processAction

        // TODO: move to ZauthUpdateTotp processAction()
        user.setAttribute(ZauthFirebaseService.ZAUTH_FIREBASE_DEVICE_TOKEN, List.of(request.getDeviceToken()));

        logger.tracef("updateDeviceRegistration: zauth device token updated for user %s in realm %s by request %s", user.getUsername(), realm.getName(), request);

        return Response.noContent().build();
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
    public Response verifyCode(@QueryParam("correlationId") @Nonnull String correlationId,
                               @QueryParam("selectedCredentialsId") String selectedCredentialsId,
                               String otpCode) {
//        cors = Cors.builder().auth().allowedMethods("POST").auth().exposedHeaders(Cors.ACCESS_CONTROL_ALLOW_METHODS);

        logger.tracef("Verifying zauth with correlation id %s", correlationId);

        Instant serverReceiveTimestamp = Instant.now();

        RealmModel realm = session.getContext().getRealm();
        if (realm == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        if (realm.getOTPPolicy() == null) {
            return Response.status(Response.Status.SERVICE_UNAVAILABLE).build();
        }
        ZauthSession zauthSession = ZauthSessionManager.getInstance().getSession(correlationId);
        if (zauthSession == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }

        AuthenticationSessionModel authSession = findAuthenticationSessionModel(realm, zauthSession);
        if (authSession == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }

        UserModel user = authSession.getAuthenticatedUser();
        if (user == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }

        zauthSession.setReceivedOtpCode(otpCode);
        zauthSession.setReceivedSelectedCredentialId(selectedCredentialsId);
        zauthSession.setReceiveTimestamp(serverReceiveTimestamp);
        zauthSession.setConsumed(false);

        EventBuilder eventBuilder = new EventBuilder(realm, session);
        AuthenticationProcessor processor = AuthorizeClientUtil.getAuthenticationProcessor(session, eventBuilder);
        processor.authenticate().close(); // TODO: check that this triggers ZauthAuthenticator.action

        return Response.noContent().build();
    }


    private AuthenticationSessionModel findAuthenticationSessionModel(RealmModel realm, ZauthSession zauthSession) {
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


    private static ZauthSession getZauthSession(ZauthDeviceRegistrationRequest request) {
        return ZauthSessionManager.getInstance().getSession(request.getCorrelationId());
    }

    private UserModel getAuthenticatedUser(RealmModel realm, ZauthSession zauthSession) {
        AuthenticationSessionModel authenticationSessionModel = findAuthenticationSessionModel(realm, zauthSession);
        if (authenticationSessionModel == null) {
            return null;
        }
        return authenticationSessionModel.getAuthenticatedUser();
    }


    protected boolean validateOTPCredential(String token, OTPCredentialModel credentialModel, OTPPolicy policy) {
        return CredentialValidation.validOTP(token, credentialModel, policy.getLookAheadWindow());
    }
}
