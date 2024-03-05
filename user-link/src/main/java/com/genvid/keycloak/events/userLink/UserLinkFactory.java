package com.genvid.keycloak.events.userLink;

import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import com.genvid.keycloak.auth.pgs.DynamoDBRequestSender;

public class UserLinkFactory implements EventListenerProviderFactory {
    private static final String ID = "user-link";
    private static DynamoDBRequestSender dynamoDBRequestSender;

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return new UserLink(session, dynamoDBRequestSender);
    }

    @Override
    public void init(Config.Scope config) {
        // NOOP
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        System.out.println("UserLine postInit entered");
        UserLinkFactory.dynamoDBRequestSender = new DynamoDBRequestSender("UserLink", 5);
        UserLinkFactory.dynamoDBRequestSender.start();
        System.out.println("UserLine postInit ended");

    }

    @Override
    public void close() {
        // NOOP
    }

    @Override
    public String getId() {
        return ID;
    }
}
