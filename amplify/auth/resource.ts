import { defineAuth, secret } from '@aws-amplify/backend';
import { postConfirmation } from './post-confirmation/resource';

/**
 * Requirements 1 & 2 + Real Gmail OTP Verification:
 * - Email OTP verification sent directly by Amazon Cognito to the user's real Gmail inbox
 * - Sign in with Google through Amazon Cognito
 * - Two Cognito Groups: "Admins" and "Users"
 * - Post Confirmation Lambda trigger that automatically assigns new users to "Users"
 */
export const auth = defineAuth({
  loginWith: {
    email: {
      verificationEmailStyle: 'CODE',
      verificationEmailSubject: 'BaatCheet — Your Verification OTP Code',
      verificationEmailBody: (createCode) =>
        `Welcome to BaatCheet!\n\nYour 6-digit verification OTP code is: ${createCode()}\n\nEnter this code in the app to verify your Gmail and activate your account.`,
    },
    externalProviders: {
      google: {
        clientId: secret('GOOGLE_CLIENT_ID'),
        clientSecret: secret('GOOGLE_CLIENT_SECRET'),
        scopes: ['email', 'profile', 'openid'],
        attributeMapping: {
          email: 'email',
          fullname: 'name',
          profilePicture: 'picture',
        },
      },
      callbackUrls: ['http://localhost:5173/', 'https://main.d1exampleamplifyapp.amplifyapp.com/'],
      logoutUrls: ['http://localhost:5173/', 'https://main.d1exampleamplifyapp.amplifyapp.com/'],
    },
  },
  userAttributes: {
    preferredUsername: {
      required: false,
      mutable: true,
    },
    fullname: {
      required: false,
      mutable: true,
    },
  },
  groups: ['Admins', 'Users'],
  triggers: {
    postConfirmation,
  },
  access: (allow) => [allow.resource(postConfirmation).to(['addUserToGroup'])],
});
