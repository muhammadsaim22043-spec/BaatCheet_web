import type { PostConfirmationTriggerHandler } from 'aws-lambda';
import {
  CognitoIdentityProviderClient,
  AdminAddUserToGroupCommand,
} from '@aws-sdk/client-cognito-identity-provider';

const cognitoClient = new CognitoIdentityProviderClient({});

/**
 * Requirement 2: Cognito Post Confirmation Lambda Trigger
 * Automatically places every newly confirmed user into the default "Users" Cognito Group.
 * Also logs structured telemetry for Amazon CloudWatch (Requirement 7).
 */
export const handler: PostConfirmationTriggerHandler = async (event) => {
  const defaultGroup = process.env.DEFAULT_GROUP_NAME || 'Users';

  console.log(
    JSON.stringify({
      level: 'INFO',
      service: 'cognito-post-confirmation',
      message: 'Processing Post Confirmation trigger for new user',
      userPoolId: event.userPoolId,
      userName: event.userName,
      triggerSource: event.triggerSource,
      targetGroup: defaultGroup,
      timestamp: new Date().toISOString(),
    })
  );

  try {
    const command = new AdminAddUserToGroupCommand({
      GroupName: defaultGroup,
      UserPoolId: event.userPoolId,
      Username: event.userName,
    });

    await cognitoClient.send(command);

    console.log(
      JSON.stringify({
        level: 'INFO',
        service: 'cognito-post-confirmation',
        message: `Successfully added user ${event.userName} to group ${defaultGroup}`,
        userName: event.userName,
        group: defaultGroup,
        timestamp: new Date().toISOString(),
      })
    );
  } catch (error) {
    console.error(
      JSON.stringify({
        level: 'ERROR',
        service: 'cognito-post-confirmation',
        message: 'Failed to assign default Cognito group to user',
        userName: event.userName,
        group: defaultGroup,
        error: error instanceof Error ? error.message : String(error),
        timestamp: new Date().toISOString(),
      })
    );
    throw error;
  }

  return event;
};
