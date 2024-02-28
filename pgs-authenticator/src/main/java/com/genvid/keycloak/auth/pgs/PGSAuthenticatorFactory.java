package com.genvid.keycloak.auth.pgs;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import com.amazonaws.services.dynamodbv2.AmazonDynamoDB;
import com.amazonaws.services.dynamodbv2.AmazonDynamoDBClientBuilder;
import com.amazonaws.services.dynamodbv2.document.DynamoDB;
import com.amazonaws.services.dynamodbv2.document.Table;

import java.util.List;

public class PGSAuthenticatorFactory implements AuthenticatorFactory {

    private static final String PROVIDER_ID = "pgs_authenticator";
    private static final Logger LOG = Logger.getLogger(PGSAuthenticatorFactory.class);

    private static AmazonDynamoDB client;
    private static DynamoDB dynamoDB;

    @Override
    public String getDisplayType() {
        return "PGS";
    }

    @Override
    public String getReferenceCategory() {
        return null;
    }

    @Override
    public boolean isConfigurable() {
        return false;
    }

    public static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED, AuthenticationExecutionModel.Requirement.DISABLED
    };

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getHelpText() {
        return "PGS authenticator. Validates that the user is authenticated with PGS";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return null;
    }

    @Override
    public void close() {
        // NOOP
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return new PGSAuthenticator(session, dynamoDB);
    }

    @Override
    public void init(Config.Scope config) {
        // NOOP
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        if (client == null) {
            AmazonDynamoDBClientBuilder builder = AmazonDynamoDBClientBuilder.standard();
            builder.setRegion("us-west-2");
            client = builder.build();
            dynamoDB = new DynamoDB(client);
            Table table = dynamoDB.getTable("keycloak_pgs_players");
            table.getItem("playerID", "test", "gamePlayerID", "test");
            LOG.info("DynamoDB reinitialized");
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
