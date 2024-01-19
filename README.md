# PGS Identity Provider for Keycloak

An extension to [Keycloak](https://www.keycloak.org/) that provides support for Authentication with PGS.

PGS is play games services. A continuity requirement is that users are be logged in automatically if they are already authenticated with PGS and PGS is linked to a 3rd party identity provider.

- PGS authenticator will check if the provided playerid and auth code are valid and if they are, it will authenticate the user.
- Following any type of authenication, this spi will save player id to a dynamodb database.

The present extension addresses all these requirements.

## Installation

1. Make sure java and maven are installed
2. cd to keycloak-pgs-spi folder
3. `run mvn package`
4. Copy the jar file into the `providers` folder of the keycloak server folder

## Configuration

In Keycloak admin console:

// TODO

1. Add pgs authenticator in the authentication flow
