import { describe, it, expect } from 'vitest';
import {
  addMemberToCommunity,
  adminDeleteCommunity,
  adminDeleteUser,
  adminToggleUserRole,
  createCommunityConversation,
  createGraphqlMessage,
  getUserProfileByUsername,
  initiateGmailSignup,
  invokeRestApiModeration,
  invokeRestApiStats,
  isRealAwsConfigured,
  joinPublicCommunity,
  markConversationMessagesAsSeen,
  searchPublicCommunities,
  searchUsersByUsername,
  signInWithUsernamePassword,
  updateUserProfile,
  verifySignupOtp,
} from './services/awsOrMockService';
import {
  LIMITS,
  validateDisplayName,
  validateFileUpload,
  validateMessageText,
  validatePassword,
  validateUsername,
} from './utils/security';
import type { AuthUser } from './types';

describe('CloudChat Auth, Profiles, Receipts & Security', () => {
  const regularUser: AuthUser = {
    id: 'u1',
    username: 'student_1',
    email: 'student@gmail.com',
    displayName: 'Student User',
    bio: '',
    avatarUrl: '',
    groups: ['Users'],
    createdAt: new Date().toISOString(),
    authProvider: 'Google (Amazon Cognito)',
  };

  const adminUser: AuthUser = {
    id: 'a1',
    username: 'admin',
    email: 'admin.cloud@gmail.com',
    displayName: 'Admin User',
    bio: '',
    avatarUrl: '',
    groups: ['Admins', 'Users'],
    createdAt: new Date().toISOString(),
    authProvider: 'Google (Amazon Cognito)',
  };

  it('defaults to local mode when placeholder user pool is configured', () => {
    expect(isRealAwsConfigured()).toBe(false);
  });

  it('enforces Gmail-only signup, OTP verification, one account per Gmail, and username+password sign in', async () => {
    const { otpCode, email } = await initiateGmailSignup({
      email: 'new.user99@gmail.com',
      username: 'new_user99',
      password: 'secretPassword',
      displayName: 'New User 99',
    });

    expect(otpCode).toHaveLength(6);

    const verifiedUser = await verifySignupOtp({ email, otpCode: otpCode || '' });
    expect(verifiedUser.username).toBe('new_user99');
    expect(verifiedUser.groups).toContain('Users');

    await expect(
      initiateGmailSignup({
        email: 'new.user99@gmail.com',
        username: 'another_username',
        password: 'secretPassword',
      })
    ).rejects.toThrow(/already linked to this Gmail/i);

    const signedIn = await signInWithUsernamePassword({
      username: 'new_user99',
      password: 'secretPassword',
    });
    expect(signedIn.email).toBe('new.user99@gmail.com');
  });

  it('supports viewing and updating own profile while hiding private Gmail from other viewers', () => {
    const updated = updateUserProfile({
      username: 'ali_raza',
      displayName: 'Ali Raza Updated',
      bio: 'Updated cloud bio',
    });
    expect(updated.displayName).toBe('Ali Raza Updated');
    expect(updated.bio).toBe('Updated cloud bio');

    // Viewing own profile includes email and join date
    const ownProfile = getUserProfileByUsername('ali_raza', 'ali_raza');
    expect(ownProfile?.email).toBe('ali.raza@gmail.com');
    expect(ownProfile?.createdAt).toBeTruthy();

    // Viewing another user's profile hides their private email
    const otherProfile = getUserProfileByUsername('ali_raza', 'sara_khan');
    expect(otherProfile?.username).toBe('ali_raza');
    expect(otherProfile?.displayName).toBe('Ali Raza Updated');
    expect(otherProfile?.email).toBeUndefined();
  });

  it('tracks message timestamps and transitions status from DELIVERED to SEEN when read', async () => {
    const msg = await createGraphqlMessage({
      conversationId: 'conv-test-receipt',
      senderUsername: 'ali_raza',
      senderEmail: 'ali.raza@gmail.com',
      senderName: 'Ali Raza',
      senderGroup: 'Users',
      content: 'Hello Sara!',
      attachmentType: 'NONE',
    });

    expect(msg.status).toBe('DELIVERED');
    expect(msg.createdAt).toBeTruthy();

    const afterSeen = markConversationMessagesAsSeen('conv-test-receipt', 'sara_khan', [msg]);
    expect(afterSeen[0].status).toBe('SEEN');
    expect(afterSeen[0].seenByUsernames).toContain('sara_khan');
  });

  it('blocks SQL injection, NoSQL injection, XSS, oversized inputs, and files >= 5 MB', () => {
    // SQL / NoSQL / XSS injection rejection
    expect(() => validateMessageText("<script>alert('xss')</script>")).toThrow(/blocked|unsafe/i);
    expect(() => validateMessageText("admin' OR '1'='1")).toThrow(/blocked|unsafe/i);
    expect(() => validateMessageText('{"$where": "this.password"}')).toThrow(/blocked|unsafe/i);
    expect(() => validateMessageText('UNION SELECT * FROM users')).toThrow(/blocked|unsafe/i);

    // 2000-character message limit
    expect(() => validateMessageText('a'.repeat(LIMITS.MESSAGE_TEXT_MAX + 1))).toThrow(/2000/i);
    expect(validateMessageText('a'.repeat(LIMITS.MESSAGE_TEXT_MAX))).toHaveLength(2000);

    // File size limit (< 5 MB) & executable block
    expect(() =>
      validateFileUpload({ name: 'big.png', size: 5 * 1024 * 1024, type: 'image/png' })
    ).toThrow(/under 5 MB/i);
    expect(() =>
      validateFileUpload({ name: 'malware.exe', size: 1024, type: 'application/octet-stream' })
    ).toThrow(/blocked/i);
    expect(() =>
      validateFileUpload({ name: 'ok.png', size: 4 * 1024 * 1024, type: 'image/png' })
    ).not.toThrow();

    // Username, password, display name limits
    expect(() => validateUsername('ab')).toThrow();
    expect(() => validateUsername('a'.repeat(LIMITS.USERNAME_MAX + 1))).toThrow();
    expect(() => validatePassword('12345')).toThrow();
    expect(() => validatePassword('a'.repeat(LIMITS.PASSWORD_MAX + 1))).toThrow();
    expect(() => validateDisplayName('a'.repeat(LIMITS.DISPLAY_NAME_MAX + 1))).toThrow();
  });

  it('enforces rate limit of 10 shares per minute per user', async () => {
    const rateTestUser = `rate_user_${Date.now()}`;
    for (let i = 0; i < LIMITS.MAX_SHARES_PER_MINUTE; i++) {
      await createGraphqlMessage({
        conversationId: 'conv-rate-test',
        senderUsername: rateTestUser,
        senderEmail: `${rateTestUser}@gmail.com`,
        senderName: 'Rate Tester',
        senderGroup: 'Users',
        content: `Message #${i + 1}`,
        attachmentType: 'NONE',
      });
    }

    // 11th message within the same minute must be rejected
    await expect(
      createGraphqlMessage({
        conversationId: 'conv-rate-test',
        senderUsername: rateTestUser,
        senderEmail: `${rateTestUser}@gmail.com`,
        senderName: 'Rate Tester',
        senderGroup: 'Users',
        content: 'Message #11 should fail',
        attachmentType: 'NONE',
      })
    ).rejects.toThrow(/Rate limit reached/i);
  });

  it('enforces creator-only member addition on communities and allows anyone to join public communities', () => {
    const matches = searchUsersByUsername('ali_raza');
    expect(matches.some((u) => u.username === 'ali_raza')).toBe(true);

    const { conversation } = createCommunityConversation({
      name: 'private-dev-club',
      visibility: 'PRIVATE',
      creator: regularUser,
      memberUsernames: [],
    });

    expect(() =>
      addMemberToCommunity({
        conversationId: conversation.id,
        actorUsername: 'ali_raza',
        targetUsername: 'sara_khan',
      })
    ).toThrow(/Only the creator/i);

    const afterCreatorAdd = addMemberToCommunity({
      conversationId: conversation.id,
      actorUsername: regularUser.username,
      targetUsername: 'sara_khan',
    });
    const updatedPrivate = afterCreatorAdd.find((c) => c.id === conversation.id);
    expect(updatedPrivate?.participantUsernames).toContain('sara_khan');

    const publicList = searchPublicCommunities('cloud-computing-9a');
    expect(publicList.length).toBeGreaterThan(0);

    const afterJoin = joinPublicCommunity({
      conversationId: publicList[0].id,
      user: regularUser,
    });
    const joinedComm = afterJoin.find((c) => c.id === publicList[0].id);
    expect(joinedComm?.participantUsernames).toContain(regularUser.username);
  });

  it('checks REST API stats and Cognito group authorization', async () => {
    const stats = await invokeRestApiStats(regularUser);
    expect(stats.authenticatedUser.email).toBe('student@gmail.com');

    const blocked = await invokeRestApiModeration(regularUser, 'DELETE_GLOBAL', 'msg-1');
    expect(blocked.status).toBe(403);

    const allowed = await invokeRestApiModeration(adminUser, 'DELETE_GLOBAL', 'msg-1');
    expect(allowed.status).toBe(200);
  });

  it('enforces admin-only authorities to delete users, toggle roles, and delete communities', () => {
    // Regular user is blocked from deleting users or communities
    expect(() => adminDeleteUser({ actor: regularUser, targetUsername: 'hamza_t' })).toThrow(
      /Forbidden/i
    );

    // Admin cannot delete themselves
    expect(() => adminDeleteUser({ actor: adminUser, targetUsername: 'admin' })).toThrow(
      /cannot delete your own/i
    );

    // Admin can toggle role and delete a user
    const afterRoleToggle = adminToggleUserRole({
      actor: adminUser,
      targetUsername: 'hamza_t',
    });
    expect(afterRoleToggle.find((u) => u.username === 'hamza_t')?.groups).toContain('Admins');

    const afterDeleteUser = adminDeleteUser({
      actor: adminUser,
      targetUsername: 'hamza_t',
    });
    expect(afterDeleteUser.users.some((u) => u.username === 'hamza_t')).toBe(false);

    // Admin can delete a community
    const { conversation } = createCommunityConversation({
      name: 'temp-comm-to-delete',
      visibility: 'PUBLIC',
      creator: regularUser,
      memberUsernames: [],
    });

    expect(() =>
      adminDeleteCommunity({ actor: regularUser, conversationId: conversation.id })
    ).toThrow(/Forbidden/i);

    const afterDeleteComm = adminDeleteCommunity({
      actor: adminUser,
      conversationId: conversation.id,
    });
    expect(afterDeleteComm.conversations.some((c) => c.id === conversation.id)).toBe(false);
  });
});
