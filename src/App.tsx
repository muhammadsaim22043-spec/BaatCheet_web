import React, { useState, useRef, useMemo, useEffect } from 'react';
import {
  Users,
  User,
  Image as ImageIcon,
  Paperclip,
  Trash2,
  Plus,
  Download,
  LogOut,
  X,
  Search,
  Lock,
  Globe,
  UserPlus,
  Check,
  CheckCheck,
  Calendar,
  Shield,
} from 'lucide-react';
import type {
  AuthUser,
  CognitoGroup,
  CommunityVisibility,
  ConversationItem,
  MessageItem,
  PublicUserProfile,
  RegisteredUser,
} from './types';
import {
  addMemberToCommunity,
  adminDeleteCommunity,
  adminDeleteUser,
  adminToggleUserRole,
  completeGoogleOAuthCallbackIfPresent,
  createCommunityConversation,
  createGraphqlMessage,
  deleteMessageFromCloud,
  ensureUserProfileInCloud,
  getOrCreateDirectConversation,
  getUserProfileByUsername,
  getVisibleConversationsForUser,
  initiateGmailSignup,
  invokeRestApiModeration,
  isRealAwsConfigured,
  joinPublicCommunity,
  loadActiveUser,
  loadLocalConversations,
  loadLocalMessages,
  loadRegisteredUsers,
  markConversationMessagesAsSeen,
  saveLocalConversations,
  saveLocalMessages,
  searchPublicCommunities,
  searchUsersByUsername,
  signInWithUsernamePassword,
  syncAllDataFromAwsCloud,
  triggerCognitoSignOut,
  triggerGoogleSignIn,
  updateUserProfile,
  uploadAttachmentToS3,
  verifySignupOtp,
} from './services/awsOrMockService';
import { LIMITS, validateFileUpload } from './utils/security';

export function App() {
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(() => loadActiveUser());
  const [authMode, setAuthMode] = useState<'signin' | 'signup' | 'otp'>('signin');

  // Sign-in form state (Username + Password)
  const [loginUsername, setLoginUsername] = useState<string>('');
  const [loginPassword, setLoginPassword] = useState<string>('');

  // Sign-up form state (Gmail + Username + Password -> OTP)
  const [signupEmail, setSignupEmail] = useState<string>('');
  const [signupUsername, setSignupUsername] = useState<string>('');
  const [signupDisplayName, setSignupDisplayName] = useState<string>('');
  const [signupPassword, setSignupPassword] = useState<string>('');
  const [otpInput, setOtpInput] = useState<string>('');
  const [generatedOtpPreview, setGeneratedOtpPreview] = useState<string | null>(null);
  const [authLoading, setAuthLoading] = useState<boolean>(false);
  const [authError, setAuthError] = useState<string | null>(null);

  // Conversations & Messages state
  const [conversations, setConversations] = useState<ConversationItem[]>(() =>
    loadLocalConversations()
  );
  const [messages, setMessages] = useState<MessageItem[]>(() => loadLocalMessages());
  const [selectedConvId, setSelectedConvId] = useState<string>('conv-comm-cloud-9a');
  const [messageText, setMessageText] = useState<string>('');
  const [pendingFile, setPendingFile] = useState<File | null>(null);
  const [isSending, setIsSending] = useState<boolean>(false);
  const [toast, setToast] = useState<string | null>(null);

  // Sidebar search state
  const [searchQuery, setSearchQuery] = useState<string>('');

  // Create Community Modal state
  const [showCreateCommunityModal, setShowCreateCommunityModal] = useState<boolean>(false);
  const [communityName, setCommunityName] = useState<string>('');
  const [communityVisibility, setCommunityVisibility] = useState<CommunityVisibility>('PUBLIC');
  const [memberSearchQuery, setMemberSearchQuery] = useState<string>('');
  const [selectedMemberUsernames, setSelectedMemberUsernames] = useState<string[]>([]);

  // Creator-only "Add Member" Modal state
  const [showAddMemberModal, setShowAddMemberModal] = useState<boolean>(false);
  const [addMemberSearch, setAddMemberSearch] = useState<string>('');

  // Profile Modal state (viewing own profile or another user's profile)
  const [viewedProfile, setViewedProfile] = useState<PublicUserProfile | null>(null);
  const [editDisplayName, setEditDisplayName] = useState<string>('');
  const [editBio, setEditBio] = useState<string>('');

  // Admin Dashboard state (visible only to 'Admins' Cognito group)
  const [showAdminDashboard, setShowAdminDashboard] = useState<boolean>(false);
  const [adminTab, setAdminTab] = useState<'users' | 'communities' | 'messages'>('users');
  const [allUsers, setAllUsers] = useState<RegisteredUser[]>(() => loadRegisteredUsers());

  const imageInputRef = useRef<HTMLInputElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const showNotice = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 3500);
  };

  const myConversations = useMemo(() => {
    if (!currentUser) return [];
    return getVisibleConversationsForUser(conversations, currentUser.username);
  }, [conversations, currentUser]);

  const activeConversation = useMemo(() => {
    if (!myConversations.length) return null;
    return myConversations.find((c) => c.id === selectedConvId) || myConversations[0];
  }, [myConversations, selectedConvId]);

  const activeMessages = useMemo(
    () => messages.filter((m) => m.conversationId === activeConversation?.id),
    [messages, activeConversation]
  );

  // Handle Google OAuth ?code=... callback on return from Cognito Hosted UI
  useEffect(() => {
    if (!isRealAwsConfigured()) return;
    void completeGoogleOAuthCallbackIfPresent().then((oauthUser) => {
      if (oauthUser) {
        setCurrentUser(oauthUser);
        showNotice(`Signed in with Google as ${oauthUser.displayName}`);
      }
    });
  }, []);

  // Automatically mark incoming messages as SEEN when opening a conversation
  useEffect(() => {
    if (!currentUser || !activeConversation) return;
    setMessages((prev) =>
      markConversationMessagesAsSeen(activeConversation.id, currentUser.username, prev)
    );
  }, [activeConversation, currentUser]);

  // Live AWS AppSync (DynamoDB) cloud sync for real multi-user search, communities & messaging
  useEffect(() => {
    if (!currentUser || !isRealAwsConfigured()) return;
    let cancelled = false;

    const pullFromCloud = async () => {
      const synced = await syncAllDataFromAwsCloud();
      if (!synced || cancelled) return;
      setAllUsers(synced.users);
      setConversations(synced.conversations);
      setMessages(synced.messages);
    };

    void ensureUserProfileInCloud(currentUser).then(() => pullFromCloud());
    const timer = window.setInterval(() => {
      void pullFromCloud();
    }, 4000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [currentUser]);

  const matchingUsers = useMemo(() => {
    if (!currentUser || !searchQuery.trim()) return [];
    const q = searchQuery.trim().toLowerCase().replace(/^@/, '');
    if (isRealAwsConfigured()) {
      return allUsers.filter(
        (u) =>
          u.username.toLowerCase() !== currentUser.username.toLowerCase() &&
          (u.username.toLowerCase().includes(q) || u.displayName.toLowerCase().includes(q))
      );
    }
    return searchUsersByUsername(searchQuery, currentUser.username);
  }, [searchQuery, currentUser, allUsers]);

  const matchingPublicCommunities = useMemo(() => {
    if (!currentUser || !searchQuery.trim()) return [];
    const q = searchQuery.trim().toLowerCase();
    if (isRealAwsConfigured()) {
      return conversations.filter(
        (c) =>
          c.type === 'COMMUNITY' && c.visibility === 'PUBLIC' && c.name.toLowerCase().includes(q)
      );
    }
    return searchPublicCommunities(searchQuery);
  }, [searchQuery, currentUser, conversations]);

  const candidateUsersForCreate = useMemo(() => {
    if (!currentUser) return [];
    if (isRealAwsConfigured()) {
      const q = memberSearchQuery.trim().toLowerCase().replace(/^@/, '');
      return allUsers.filter(
        (u) =>
          u.username.toLowerCase() !== currentUser.username.toLowerCase() &&
          (!q || u.username.toLowerCase().includes(q) || u.displayName.toLowerCase().includes(q))
      );
    }
    return searchUsersByUsername(memberSearchQuery, currentUser.username);
  }, [memberSearchQuery, currentUser, allUsers]);

  const candidateUsersForAddMember = useMemo(() => {
    if (!currentUser || !activeConversation) return [];
    const baseList = isRealAwsConfigured()
      ? allUsers.filter((u) => {
          const q = addMemberSearch.trim().toLowerCase().replace(/^@/, '');
          return (
            u.username.toLowerCase() !== currentUser.username.toLowerCase() &&
            (!q || u.username.toLowerCase().includes(q) || u.displayName.toLowerCase().includes(q))
          );
        })
      : searchUsersByUsername(addMemberSearch, currentUser.username);

    return baseList.filter(
      (u) =>
        !activeConversation.participantUsernames.some(
          (p) => p.toLowerCase() === u.username.toLowerCase()
        )
    );
  }, [addMemberSearch, currentUser, activeConversation, allUsers]);

  // ---------------------------------------------------------------------------
  // Profile Viewing & Updating Handlers
  // ---------------------------------------------------------------------------
  const handleOpenProfile = (targetUsername: string) => {
    if (!currentUser) return;
    const profile = getUserProfileByUsername(targetUsername, currentUser.username);
    if (!profile) {
      showNotice(`Profile for @${targetUsername} not found`);
      return;
    }
    setViewedProfile(profile);
    if (profile.username.toLowerCase() === currentUser.username.toLowerCase()) {
      setEditDisplayName(profile.displayName);
      setEditBio(profile.bio);
    }
  };

  const handleSaveOwnProfile = (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentUser) return;
    try {
      const updatedUser = updateUserProfile({
        username: currentUser.username,
        displayName: editDisplayName,
        bio: editBio,
      });
      setCurrentUser(updatedUser);
      setViewedProfile({
        id: updatedUser.id,
        username: updatedUser.username,
        displayName: updatedUser.displayName,
        bio: updatedUser.bio,
        groups: updatedUser.groups,
        createdAt: updatedUser.createdAt,
        email: updatedUser.email,
      });
      showNotice('Profile updated');
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Failed to update profile');
    }
  };

  // ---------------------------------------------------------------------------
  // Authentication Handlers
  // ---------------------------------------------------------------------------
  const handleSignInSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setAuthLoading(true);
    try {
      const user = await signInWithUsernamePassword({
        username: loginUsername,
        password: loginPassword,
      });
      setCurrentUser(user);
      setLoginPassword('');
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Sign in failed');
    } finally {
      setAuthLoading(false);
    }
  };

  const handleSignUpSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setAuthLoading(true);
    try {
      const res = await initiateGmailSignup({
        email: signupEmail,
        username: signupUsername,
        password: signupPassword,
        displayName: signupDisplayName,
      });
      setGeneratedOtpPreview(res.otpCode);
      setOtpInput('');
      setAuthMode('otp');
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Sign up failed');
    } finally {
      setAuthLoading(false);
    }
  };

  const handleVerifyOtpSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setAuthLoading(true);
    try {
      const user = await verifySignupOtp({
        email: signupEmail,
        otpCode: otpInput,
      });
      setCurrentUser(user);
      setGeneratedOtpPreview(null);
      setSignupPassword('');
      setOtpInput('');
      showNotice(`Verified! Signed in as ${user.displayName}`);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'OTP verification failed');
    } finally {
      setAuthLoading(false);
    }
  };

  const handleSignOut = async () => {
    await triggerCognitoSignOut();
    setCurrentUser(null);
    setViewedProfile(null);
    setShowAdminDashboard(false);
    setAuthMode('signin');
    setAuthError(null);
  };

  // ---------------------------------------------------------------------------
  // Admin Dashboard Handlers
  // ---------------------------------------------------------------------------
  const handleToggleAdminDashboard = () => {
    if (!currentUser?.groups.includes('Admins')) return;
    setAllUsers(loadRegisteredUsers());
    setShowAdminDashboard((prev) => !prev);
  };

  const handleAdminDeleteUser = (targetUsername: string) => {
    if (!currentUser) return;
    try {
      const res = adminDeleteUser({ actor: currentUser, targetUsername });
      setAllUsers(res.users);
      setConversations(res.conversations);
      setMessages(res.messages);
      showNotice(`Deleted user @${targetUsername}`);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Failed to delete user');
    }
  };

  const handleAdminToggleRole = (targetUsername: string) => {
    if (!currentUser) return;
    try {
      const updated = adminToggleUserRole({ actor: currentUser, targetUsername });
      setAllUsers(updated);
      showNotice(`Updated role for @${targetUsername}`);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Failed to update role');
    }
  };

  const handleAdminDeleteCommunity = (conversationId: string, name: string) => {
    if (!currentUser) return;
    try {
      const res = adminDeleteCommunity({ actor: currentUser, conversationId });
      setConversations(res.conversations);
      setMessages(res.messages);
      showNotice(`Deleted community #${name}`);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Failed to delete community');
    }
  };

  // ---------------------------------------------------------------------------
  // File Selection (Strict < 5 MB & Security Guard)
  // ---------------------------------------------------------------------------
  const handleFileSelected = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = '';
    if (!f) return;
    try {
      validateFileUpload(f);
      setPendingFile(f);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Invalid file');
    }
  };

  // ---------------------------------------------------------------------------
  // Messaging, User Search & Community Handlers
  // ---------------------------------------------------------------------------
  const handleStartDirectChatWithUser = (targetUser: RegisteredUser) => {
    if (!currentUser) return;
    const { conversation, allConversations } = getOrCreateDirectConversation(
      currentUser,
      targetUser
    );
    setConversations(allConversations);
    setSelectedConvId(conversation.id);
    setSearchQuery('');
    setViewedProfile(null);
  };

  const handleJoinPublicCommunity = (comm: ConversationItem) => {
    if (!currentUser) return;
    try {
      const updated = joinPublicCommunity({
        conversationId: comm.id,
        user: currentUser,
      });
      setConversations(updated);
      setSelectedConvId(comm.id);
      setSearchQuery('');
      showNotice(`Joined #${comm.name}`);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Could not join community');
    }
  };

  const handleToggleSelectMember = (uname: string) => {
    setSelectedMemberUsernames((prev) =>
      prev.includes(uname) ? prev.filter((u) => u !== uname) : [...prev, uname]
    );
  };

  const handleCreateCommunitySubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentUser) return;
    try {
      const { conversation, allConversations } = createCommunityConversation({
        name: communityName,
        visibility: communityVisibility,
        creator: currentUser,
        memberUsernames: selectedMemberUsernames,
      });
      setConversations(allConversations);
      setSelectedConvId(conversation.id);
      setShowCreateCommunityModal(false);
      setCommunityName('');
      setSelectedMemberUsernames([]);
      setMemberSearchQuery('');
      showNotice(`Created ${communityVisibility.toLowerCase()} community #${conversation.name}`);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Failed to create community');
    }
  };

  const handleCreatorAddMember = (targetUsername: string) => {
    if (!currentUser || !activeConversation) return;
    try {
      const updated = addMemberToCommunity({
        conversationId: activeConversation.id,
        actorUsername: currentUser.username,
        targetUsername,
      });
      setConversations(updated);
      showNotice(`Added @${targetUsername} to #${activeConversation.name}`);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Failed to add member');
    }
  };

  const handleSendMessage = async (e: React.FormEvent) => {
    e.preventDefault();
    if ((!messageText.trim() && !pendingFile) || !activeConversation || !currentUser || isSending) {
      return;
    }

    setIsSending(true);
    try {
      let attachmentData:
        | {
            s3Key: string;
            previewUrl: string;
            attachmentType: 'NONE' | 'IMAGE' | 'FILE';
            fileName: string;
            mimeType: string;
            sizeBytes: number;
          }
        | undefined;

      if (pendingFile) {
        attachmentData = await uploadAttachmentToS3(pendingFile, currentUser.email);
      }

      const primaryGroup: CognitoGroup = currentUser.groups.includes('Admins') ? 'Admins' : 'Users';

      const createdMsg = await createGraphqlMessage({
        conversationId: activeConversation.id,
        senderUsername: currentUser.username,
        senderEmail: currentUser.email,
        senderName: currentUser.displayName,
        senderGroup: primaryGroup,
        content: messageText.trim(),
        attachmentType: attachmentData ? attachmentData.attachmentType : 'NONE',
        attachmentS3Key: attachmentData?.s3Key,
        attachmentUrl: attachmentData?.previewUrl,
        attachmentFileName: attachmentData?.fileName,
        attachmentMimeType: attachmentData?.mimeType,
        attachmentSizeBytes: attachmentData?.sizeBytes,
      });

      const updatedMessages = [...messages, createdMsg];
      setMessages(updatedMessages);
      saveLocalMessages(updatedMessages);

      const previewLabel =
        createdMsg.content ||
        (createdMsg.attachmentType === 'IMAGE'
          ? 'Sent a photo'
          : `Sent a file: ${createdMsg.attachmentFileName}`);

      const updatedConversations = conversations.map((c) =>
        c.id === activeConversation.id
          ? {
              ...c,
              lastMessagePreview: previewLabel,
              lastMessageAt: createdMsg.createdAt,
            }
          : c
      );
      setConversations(updatedConversations);
      saveLocalConversations(updatedConversations);

      setMessageText('');
      setPendingFile(null);
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Message could not be sent');
    } finally {
      setIsSending(false);
    }
  };

  const handleDeleteMessage = async (msg: MessageItem) => {
    if (!currentUser) return;
    if (msg.senderUsername !== currentUser.username) {
      const res = await invokeRestApiModeration(currentUser, 'DELETE_GLOBAL', msg.id);
      if (!res.ok) {
        showNotice('You can only delete your own messages');
        return;
      }
    }
    deleteMessageFromCloud(msg.id);
    const updated = messages.filter((m) => m.id !== msg.id);
    setMessages(updated);
    saveLocalMessages(updated);
  };

  const getDirectPeerUsername = (conv: ConversationItem): string => {
    if (!currentUser) return conv.name;
    const other = conv.participantUsernames.find(
      (u) => u.toLowerCase() !== currentUser.username.toLowerCase()
    );
    return other || conv.name;
  };

  const getDisplayNameForUsername = (username: string, fallbackName?: string): string => {
    if (currentUser && currentUser.username.toLowerCase() === username.toLowerCase()) {
      return currentUser.displayName;
    }
    const profile = getUserProfileByUsername(username);
    return profile?.displayName || fallbackName || username;
  };

  const formatBytes = (bytes?: number) => {
    if (!bytes) return '';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  const formatJoinDate = (iso: string) => {
    try {
      return new Date(iso).toLocaleDateString(undefined, {
        year: 'numeric',
        month: 'long',
        day: 'numeric',
      });
    } catch {
      return 'Recently';
    }
  };

  const renderStatusIndicator = (msg: MessageItem) => {
    const status = msg.status || 'DELIVERED';
    if (status === 'SEEN') {
      return (
        <span className="status-receipt seen" title="Seen">
          <CheckCheck size={13} />
          <span>Seen</span>
        </span>
      );
    }
    if (status === 'DELIVERED') {
      return (
        <span className="status-receipt delivered" title="Delivered">
          <CheckCheck size={13} />
          <span>Delivered</span>
        </span>
      );
    }
    return (
      <span className="status-receipt sent" title="Sent">
        <Check size={13} />
        <span>Sent</span>
      </span>
    );
  };

  // ===========================================================================
  // AUTH SCREEN (Sign In with Username+Password | Sign Up with Gmail + OTP)
  // ===========================================================================
  if (!currentUser) {
    return (
      <div className="login-page">
        <div className="login-box">
          <h1 className="logo-text">BaatCheet</h1>

          {authMode !== 'otp' && (
            <div className="auth-tabs">
              <button
                type="button"
                className={authMode === 'signin' ? 'active' : ''}
                onClick={() => {
                  setAuthMode('signin');
                  setAuthError(null);
                }}
              >
                Sign In
              </button>
              <button
                type="button"
                className={authMode === 'signup' ? 'active' : ''}
                onClick={() => {
                  setAuthMode('signup');
                  setAuthError(null);
                }}
              >
                Sign Up
              </button>
            </div>
          )}

          {authError && <div className="auth-error">{authError}</div>}

          {authMode === 'signin' && (
            <form onSubmit={handleSignInSubmit} className="auth-form">
              <input
                type="text"
                required
                maxLength={LIMITS.EMAIL_MAX}
                placeholder={
                  isRealAwsConfigured() ? 'Gmail or Username' : 'Username (e.g. ali_raza)'
                }
                value={loginUsername}
                onChange={(e) => setLoginUsername(e.target.value)}
              />
              <input
                type="password"
                required
                maxLength={LIMITS.PASSWORD_MAX}
                placeholder="Password"
                value={loginPassword}
                onChange={(e) => setLoginPassword(e.target.value)}
              />
              <button type="submit" className="login-btn primary" disabled={authLoading}>
                {authLoading ? 'Signing in...' : 'Sign In'}
              </button>

              {isRealAwsConfigured() && (
                <button
                  type="button"
                  className="login-btn secondary"
                  onClick={() => triggerGoogleSignIn()}
                >
                  Continue with Google
                </button>
              )}

              {!isRealAwsConfigured() && (
                <div className="demo-accounts-hint">
                  <span>Local test accounts:</span>
                  <code>ali_raza / pass123</code>
                  <code>sara_khan / pass123</code>
                  <code>admin / admin123 (Admin)</code>
                </div>
              )}
            </form>
          )}

          {authMode === 'signup' && (
            <form onSubmit={handleSignUpSubmit} className="auth-form">
              <input
                type="email"
                required
                maxLength={LIMITS.EMAIL_MAX}
                placeholder="Gmail address (you@gmail.com)"
                value={signupEmail}
                onChange={(e) => setSignupEmail(e.target.value)}
              />
              <input
                type="text"
                required
                maxLength={LIMITS.USERNAME_MAX}
                placeholder={`Username (${LIMITS.USERNAME_MIN}–${LIMITS.USERNAME_MAX} chars)`}
                value={signupUsername}
                onChange={(e) => setSignupUsername(e.target.value)}
              />
              <input
                type="text"
                maxLength={LIMITS.DISPLAY_NAME_MAX}
                placeholder={`Display name (max ${LIMITS.DISPLAY_NAME_MAX} chars)`}
                value={signupDisplayName}
                onChange={(e) => setSignupDisplayName(e.target.value)}
              />
              <input
                type="password"
                required
                maxLength={LIMITS.PASSWORD_MAX}
                placeholder={`Password (${LIMITS.PASSWORD_MIN}–${LIMITS.PASSWORD_MAX} chars)`}
                value={signupPassword}
                onChange={(e) => setSignupPassword(e.target.value)}
              />
              <button type="submit" className="login-btn primary" disabled={authLoading}>
                {authLoading ? 'Sending OTP...' : 'Send OTP to Gmail'}
              </button>
              <p className="auth-footnote">Only one account can be linked to one Gmail address.</p>
            </form>
          )}

          {authMode === 'otp' && (
            <form onSubmit={handleVerifyOtpSubmit} className="auth-form">
              <p className="login-desc">
                Enter the 6-digit OTP code sent to <strong>{signupEmail}</strong>
              </p>

              {generatedOtpPreview ? (
                <div className="otp-preview-box">
                  <span>Local Dev OTP Code:</span>
                  <strong>{generatedOtpPreview}</strong>
                </div>
              ) : (
                <p className="auth-footnote">
                  Check your Gmail inbox (and Spam folder) for the 6-digit OTP email from BaatCheet.
                </p>
              )}

              <input
                type="text"
                required
                maxLength={6}
                placeholder="6-digit OTP code"
                value={otpInput}
                onChange={(e) => setOtpInput(e.target.value)}
              />

              <button type="submit" className="login-btn primary" disabled={authLoading}>
                {authLoading ? 'Verifying...' : 'Verify & Create Account'}
              </button>
              <button
                type="button"
                className="login-btn secondary"
                onClick={() => setAuthMode('signup')}
              >
                Back
              </button>
            </form>
          )}
        </div>
      </div>
    );
  }

  const isCreatorOfActiveCommunity =
    activeConversation?.type === 'COMMUNITY' &&
    activeConversation.createdByUsername.toLowerCase() === currentUser.username.toLowerCase();

  const isViewingOwnProfile =
    viewedProfile && viewedProfile.username.toLowerCase() === currentUser.username.toLowerCase();

  // ===========================================================================
  // MAIN INSTAGRAM DM LAYOUT
  // ===========================================================================
  return (
    <div className="dm-layout">
      {toast && <div className="toast-pill">{toast}</div>}

      {/* Left Sidebar */}
      <aside className="dm-sidebar">
        <div className="dm-sidebar-top">
          <button
            type="button"
            className="profile-trigger-btn"
            onClick={() => handleOpenProfile(currentUser.username)}
            title="View & edit your profile"
          >
            <div className="dm-avatar tiny">
              <User size={14} />
            </div>
            <span className="username-title">{currentUser.displayName}</span>
          </button>

          <div className="sidebar-actions">
            {currentUser.groups.includes('Admins') && (
              <button
                type="button"
                className={`icon-button ${showAdminDashboard ? 'active-icon' : ''}`}
                onClick={handleToggleAdminDashboard}
                title="Admin Dashboard"
              >
                <Shield size={18} />
              </button>
            )}
            <button
              type="button"
              className="icon-button"
              onClick={() => setShowCreateCommunityModal(true)}
              title="Create Community"
            >
              <Plus size={20} />
            </button>
            <button type="button" className="icon-button" onClick={handleSignOut} title="Sign Out">
              <LogOut size={18} />
            </button>
          </div>
        </div>

        {/* Search Input for Users (@username) and Public Communities */}
        <div className="dm-search-box">
          <div className="dm-search-input-wrap">
            <Search size={15} />
            <input
              type="text"
              maxLength={LIMITS.SEARCH_QUERY_MAX}
              placeholder="Search username or public group..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            {searchQuery && (
              <button type="button" className="clear-search-btn" onClick={() => setSearchQuery('')}>
                <X size={14} />
              </button>
            )}
          </div>
        </div>

        {/* Live Search Results or Conversations List */}
        {searchQuery.trim() ? (
          <div className="dm-list">
            <div className="dm-list-header">Users</div>
            {matchingUsers.length === 0 ? (
              <div className="dm-empty-hint">No users found for &ldquo;{searchQuery}&rdquo;</div>
            ) : (
              matchingUsers.map((u) => (
                <div key={u.id} className="dm-search-result-row">
                  <button
                    type="button"
                    className="dm-search-user-click"
                    onClick={() => handleOpenProfile(u.username)}
                    title="View profile"
                  >
                    <div className="dm-avatar small">
                      <User size={16} />
                    </div>
                    <div className="dm-item-body">
                      <div className="dm-item-name">@{u.username}</div>
                      <div className="dm-item-preview">{u.displayName}</div>
                    </div>
                  </button>
                  <button
                    type="button"
                    className="pill-action-btn"
                    onClick={() => handleStartDirectChatWithUser(u)}
                  >
                    Message
                  </button>
                </div>
              ))
            )}

            <div className="dm-list-header">Public Communities</div>
            {matchingPublicCommunities.length === 0 ? (
              <div className="dm-empty-hint">No public communities found</div>
            ) : (
              matchingPublicCommunities.map((comm) => {
                const isAlreadyMember = comm.participantUsernames.some(
                  (p) => p.toLowerCase() === currentUser.username.toLowerCase()
                );
                return (
                  <div key={comm.id} className="dm-search-result-row">
                    <div className="dm-avatar small">
                      <Globe size={16} />
                    </div>
                    <div className="dm-item-body">
                      <div className="dm-item-name">#{comm.name}</div>
                      <div className="dm-item-preview">
                        Public · {comm.participantUsernames.length} members
                      </div>
                    </div>
                    <button
                      type="button"
                      className="pill-action-btn"
                      onClick={() =>
                        isAlreadyMember
                          ? (setSelectedConvId(comm.id), setSearchQuery(''))
                          : handleJoinPublicCommunity(comm)
                      }
                    >
                      {isAlreadyMember ? 'Open' : 'Join'}
                    </button>
                  </div>
                );
              })
            )}
          </div>
        ) : (
          <>
            <div className="dm-list-header">Messages & Communities</div>
            <div className="dm-list">
              {myConversations.map((conv) => {
                const isSelected = conv.id === activeConversation?.id;
                const title =
                  conv.type === 'DIRECT'
                    ? getDisplayNameForUsername(getDirectPeerUsername(conv))
                    : `#${conv.name}`;
                return (
                  <button
                    key={conv.id}
                    type="button"
                    className={`dm-item ${!showAdminDashboard && isSelected ? 'active' : ''}`}
                    onClick={() => {
                      setSelectedConvId(conv.id);
                      setShowAdminDashboard(false);
                    }}
                  >
                    <div className="dm-avatar">
                      {conv.type === 'DIRECT' ? (
                        <User size={18} />
                      ) : conv.visibility === 'PRIVATE' ? (
                        <Lock size={17} />
                      ) : (
                        <Globe size={17} />
                      )}
                    </div>
                    <div className="dm-item-body">
                      <div className="dm-item-name">{title}</div>
                      <div className="dm-item-preview">{conv.lastMessagePreview}</div>
                    </div>
                  </button>
                );
              })}
            </div>
          </>
        )}
      </aside>

      {/* Main Chat Area OR Admin Dashboard */}
      <main className="dm-main">
        {showAdminDashboard && currentUser.groups.includes('Admins') ? (
          <div className="admin-dashboard">
            <header className="dm-header">
              <div className="dm-header-user">
                <div className="dm-avatar small">
                  <Shield size={16} />
                </div>
                <div className="dm-header-text">
                  <div className="dm-header-title">Admin Dashboard</div>
                  <div className="dm-header-sub">Manage users, communities & messages</div>
                </div>
              </div>
              <button
                type="button"
                className="pill-action-btn"
                onClick={() => setShowAdminDashboard(false)}
              >
                Back to Chats
              </button>
            </header>

            <div className="admin-content">
              <div className="admin-stats-row">
                <div className="admin-stat-box">
                  <span className="admin-stat-num">{allUsers.length}</span>
                  <span className="admin-stat-label">Users</span>
                </div>
                <div className="admin-stat-box">
                  <span className="admin-stat-num">
                    {conversations.filter((c) => c.type === 'COMMUNITY').length}
                  </span>
                  <span className="admin-stat-label">Communities</span>
                </div>
                <div className="admin-stat-box">
                  <span className="admin-stat-num">{messages.length}</span>
                  <span className="admin-stat-label">Messages</span>
                </div>
              </div>

              <div className="admin-tabs">
                <button
                  type="button"
                  className={adminTab === 'users' ? 'active' : ''}
                  onClick={() => setAdminTab('users')}
                >
                  Users ({allUsers.length})
                </button>
                <button
                  type="button"
                  className={adminTab === 'communities' ? 'active' : ''}
                  onClick={() => setAdminTab('communities')}
                >
                  Communities ({conversations.filter((c) => c.type === 'COMMUNITY').length})
                </button>
                <button
                  type="button"
                  className={adminTab === 'messages' ? 'active' : ''}
                  onClick={() => setAdminTab('messages')}
                >
                  Messages ({messages.length})
                </button>
              </div>

              {adminTab === 'users' && (
                <div className="admin-list">
                  {allUsers.map((u) => {
                    const isSelf = u.username.toLowerCase() === currentUser.username.toLowerCase();
                    const isUserAdmin = u.groups.includes('Admins');
                    return (
                      <div key={u.id} className="admin-row">
                        <div className="admin-row-info">
                          <div className="admin-row-title">
                            {u.displayName} <span className="admin-muted">(@{u.username})</span>
                            <span className="admin-role-tag">{isUserAdmin ? 'Admin' : 'User'}</span>
                          </div>
                          <div className="admin-row-sub">
                            {u.email} · Joined {formatJoinDate(u.createdAt)}
                          </div>
                        </div>
                        {!isSelf && (
                          <div className="admin-row-actions">
                            <button
                              type="button"
                              className="admin-outline-btn"
                              onClick={() => handleAdminToggleRole(u.username)}
                            >
                              {isUserAdmin ? 'Remove Admin' : 'Make Admin'}
                            </button>
                            <button
                              type="button"
                              className="admin-delete-btn"
                              onClick={() => handleAdminDeleteUser(u.username)}
                            >
                              Delete
                            </button>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}

              {adminTab === 'communities' && (
                <div className="admin-list">
                  {conversations.filter((c) => c.type === 'COMMUNITY').length === 0 ? (
                    <div className="dm-empty-hint">No communities exist.</div>
                  ) : (
                    conversations
                      .filter((c) => c.type === 'COMMUNITY')
                      .map((comm) => (
                        <div key={comm.id} className="admin-row">
                          <div className="admin-row-info">
                            <div className="admin-row-title">
                              #{comm.name}
                              <span className="admin-role-tag">
                                {comm.visibility === 'PRIVATE' ? 'Private' : 'Public'}
                              </span>
                            </div>
                            <div className="admin-row-sub">
                              Creator: {getDisplayNameForUsername(comm.createdByUsername)} ·{' '}
                              {comm.participantUsernames.length} members
                            </div>
                          </div>
                          <div className="admin-row-actions">
                            <button
                              type="button"
                              className="admin-delete-btn"
                              onClick={() => handleAdminDeleteCommunity(comm.id, comm.name)}
                            >
                              Delete
                            </button>
                          </div>
                        </div>
                      ))
                  )}
                </div>
              )}

              {adminTab === 'messages' && (
                <div className="admin-list">
                  {messages.length === 0 ? (
                    <div className="dm-empty-hint">No messages yet.</div>
                  ) : (
                    [...messages].reverse().map((m) => (
                      <div key={m.id} className="admin-row">
                        <div className="admin-row-info">
                          <div className="admin-row-title">
                            {getDisplayNameForUsername(m.senderUsername, m.senderName)}{' '}
                            <span className="admin-muted">
                              · {new Date(m.createdAt).toLocaleString()}
                            </span>
                          </div>
                          <div className="admin-row-sub">
                            {m.content || `[${m.attachmentType}: ${m.attachmentFileName}]`}
                          </div>
                        </div>
                        <div className="admin-row-actions">
                          <button
                            type="button"
                            className="admin-delete-btn"
                            onClick={() => handleDeleteMessage(m)}
                          >
                            Delete
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>
          </div>
        ) : activeConversation ? (
          <>
            <header className="dm-header">
              {activeConversation.type === 'DIRECT' ? (
                <button
                  type="button"
                  className="dm-header-user clickable"
                  onClick={() => handleOpenProfile(getDirectPeerUsername(activeConversation))}
                  title="Click to view profile"
                >
                  <div className="dm-avatar small">
                    <User size={16} />
                  </div>
                  <div className="dm-header-text">
                    <div className="dm-header-title">
                      {getDisplayNameForUsername(getDirectPeerUsername(activeConversation))}
                    </div>
                    <div className="dm-header-sub">View profile</div>
                  </div>
                </button>
              ) : (
                <div className="dm-header-user">
                  <div className="dm-avatar small">
                    {activeConversation.visibility === 'PRIVATE' ? (
                      <Lock size={15} />
                    ) : (
                      <Globe size={15} />
                    )}
                  </div>
                  <div className="dm-header-text">
                    <div className="dm-header-title">#{activeConversation.name}</div>
                    <div className="dm-header-sub">
                      {activeConversation.visibility === 'PRIVATE' ? 'Private' : 'Public'} · Created
                      by{' '}
                      <button
                        type="button"
                        className="inline-profile-link"
                        onClick={() => handleOpenProfile(activeConversation.createdByUsername)}
                      >
                        {getDisplayNameForUsername(activeConversation.createdByUsername)}
                      </button>{' '}
                      · {activeConversation.participantUsernames.length} members
                    </div>
                  </div>
                </div>
              )}

              {isCreatorOfActiveCommunity && (
                <button
                  type="button"
                  className="pill-action-btn"
                  onClick={() => {
                    setAddMemberSearch('');
                    setShowAddMemberModal(true);
                  }}
                >
                  <UserPlus size={14} />
                  <span>Add Member</span>
                </button>
              )}
            </header>

            <div className="dm-messages">
              {activeMessages.map((msg) => {
                const isMine =
                  msg.senderUsername?.toLowerCase() === currentUser.username.toLowerCase();
                return (
                  <div key={msg.id} className={`dm-msg-row ${isMine ? 'mine' : 'theirs'}`}>
                    <div className="dm-msg-group">
                      {!isMine && (
                        <button
                          type="button"
                          className="dm-sender-label"
                          onClick={() => handleOpenProfile(msg.senderUsername)}
                          title="View profile"
                        >
                          {getDisplayNameForUsername(msg.senderUsername, msg.senderName)}
                        </button>
                      )}

                      {msg.attachmentType === 'IMAGE' && msg.attachmentUrl && (
                        <div className="dm-image-attachment">
                          <img
                            src={msg.attachmentUrl}
                            alt={msg.attachmentFileName || 'Shared image'}
                          />
                        </div>
                      )}

                      {msg.attachmentType === 'FILE' && (
                        <div className="dm-file-attachment">
                          <div className="dm-file-info">
                            <span className="dm-file-name">{msg.attachmentFileName}</span>
                            <span className="dm-file-size">
                              {formatBytes(msg.attachmentSizeBytes)}
                            </span>
                          </div>
                          {msg.attachmentUrl && (
                            <a
                              href={msg.attachmentUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              download={msg.attachmentFileName}
                              className="dm-file-dl"
                              title="Download file"
                            >
                              <Download size={16} />
                            </a>
                          )}
                        </div>
                      )}

                      {msg.content && <div className="dm-bubble">{msg.content}</div>}

                      <div className="dm-msg-meta">
                        <span>
                          {new Date(msg.createdAt).toLocaleTimeString([], {
                            hour: '2-digit',
                            minute: '2-digit',
                          })}
                        </span>
                        {isMine && renderStatusIndicator(msg)}
                        {(isMine || currentUser.groups.includes('Admins')) && (
                          <button
                            type="button"
                            className="dm-delete-btn"
                            onClick={() => handleDeleteMessage(msg)}
                            title="Delete message"
                          >
                            <Trash2 size={12} />
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Composer */}
            <div className="dm-composer-wrapper">
              {pendingFile && (
                <div className="dm-pending-file">
                  <span>
                    {pendingFile.name} ({formatBytes(pendingFile.size)})
                  </span>
                  <button type="button" onClick={() => setPendingFile(null)}>
                    <X size={14} />
                  </button>
                </div>
              )}

              <form className="dm-composer-pill" onSubmit={handleSendMessage}>
                <input
                  ref={imageInputRef}
                  type="file"
                  accept="image/*"
                  hidden
                  onChange={handleFileSelected}
                />
                <input ref={fileInputRef} type="file" hidden onChange={handleFileSelected} />

                <button
                  type="button"
                  className="icon-button"
                  title="Share Photo (< 5 MB)"
                  onClick={() => imageInputRef.current?.click()}
                >
                  <ImageIcon size={20} />
                </button>

                <button
                  type="button"
                  className="icon-button"
                  title="Share File (< 5 MB)"
                  onClick={() => fileInputRef.current?.click()}
                >
                  <Paperclip size={20} />
                </button>

                <input
                  type="text"
                  className="dm-input"
                  maxLength={LIMITS.MESSAGE_TEXT_MAX}
                  placeholder="Message..."
                  value={messageText}
                  onChange={(e) => setMessageText(e.target.value)}
                />

                {messageText.length > 1600 && (
                  <span className="char-counter">
                    {messageText.length}/{LIMITS.MESSAGE_TEXT_MAX}
                  </span>
                )}

                {(messageText.trim() || pendingFile) && (
                  <button type="submit" className="dm-send-link" disabled={isSending}>
                    {isSending ? '...' : 'Send'}
                  </button>
                )}
              </form>
            </div>
          </>
        ) : (
          <div className="dm-empty-state">
            <Users size={36} />
            <p>Search for a username or public community on the left to start chatting.</p>
          </div>
        )}
      </main>

      {/* Profile Modal (View Own / Edit Own OR View Other User's Profile) */}
      {viewedProfile && (
        <div className="modal-overlay">
          <div className="modal-box">
            <div className="modal-header">
              <span>{isViewingOwnProfile ? 'Your Profile' : 'Profile'}</span>
              <button type="button" className="icon-button" onClick={() => setViewedProfile(null)}>
                <X size={18} />
              </button>
            </div>

            <div className="profile-modal-body">
              <div className="profile-hero">
                <div className="dm-avatar large">
                  <User size={28} />
                </div>
                <div className="profile-identity">
                  <div className="profile-display-name">{viewedProfile.displayName}</div>
                  <div className="profile-handle">@{viewedProfile.username}</div>
                </div>
              </div>

              <div className="profile-meta-list">
                <div className="profile-meta-row">
                  <Calendar size={14} />
                  <span>Joined {formatJoinDate(viewedProfile.createdAt)}</span>
                </div>
                {viewedProfile.email && (
                  <div className="profile-meta-row">
                    <span>Gmail: {viewedProfile.email}</span>
                  </div>
                )}
              </div>

              {isViewingOwnProfile ? (
                <form onSubmit={handleSaveOwnProfile} className="profile-edit-form">
                  <label className="profile-field">
                    <span>Display Name (max {LIMITS.DISPLAY_NAME_MAX})</span>
                    <input
                      type="text"
                      required
                      maxLength={LIMITS.DISPLAY_NAME_MAX}
                      value={editDisplayName}
                      onChange={(e) => setEditDisplayName(e.target.value)}
                    />
                  </label>
                  <label className="profile-field">
                    <span>Bio (max {LIMITS.BIO_MAX})</span>
                    <textarea
                      rows={3}
                      maxLength={LIMITS.BIO_MAX}
                      placeholder="Write a short bio..."
                      value={editBio}
                      onChange={(e) => setEditBio(e.target.value)}
                    />
                  </label>
                  <button type="submit" className="modal-submit">
                    Save Changes
                  </button>
                </form>
              ) : (
                <div className="profile-readonly">
                  {viewedProfile.bio ? (
                    <p className="profile-bio-text">{viewedProfile.bio}</p>
                  ) : (
                    <p className="profile-bio-empty">No bio added yet.</p>
                  )}
                  <button
                    type="button"
                    className="modal-submit"
                    onClick={() => {
                      const found = searchUsersByUsername(viewedProfile.username).find(
                        (u) => u.username.toLowerCase() === viewedProfile.username.toLowerCase()
                      );
                      if (found) handleStartDirectChatWithUser(found);
                    }}
                  >
                    Message @{viewedProfile.username}
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Create Community Modal (Public or Private) */}
      {showCreateCommunityModal && (
        <div className="modal-overlay">
          <div className="modal-box">
            <div className="modal-header">
              <span>Create Community</span>
              <button
                type="button"
                className="icon-button"
                onClick={() => setShowCreateCommunityModal(false)}
              >
                <X size={18} />
              </button>
            </div>
            <form onSubmit={handleCreateCommunitySubmit} className="modal-form">
              <div className="type-toggle">
                <button
                  type="button"
                  className={communityVisibility === 'PUBLIC' ? 'active' : ''}
                  onClick={() => setCommunityVisibility('PUBLIC')}
                >
                  Public
                </button>
                <button
                  type="button"
                  className={communityVisibility === 'PRIVATE' ? 'active' : ''}
                  onClick={() => setCommunityVisibility('PRIVATE')}
                >
                  Private
                </button>
              </div>

              <p className="modal-hint">
                {communityVisibility === 'PUBLIC'
                  ? 'Anyone can search and join this public community.'
                  : 'Only you (the creator) can add members to this private community.'}
              </p>

              <input
                type="text"
                required
                maxLength={LIMITS.COMMUNITY_NAME_MAX}
                placeholder="Community name (e.g. cloud-study-group)"
                value={communityName}
                onChange={(e) => setCommunityName(e.target.value)}
              />

              <input
                type="text"
                maxLength={LIMITS.SEARCH_QUERY_MAX}
                placeholder="Search username to add members..."
                value={memberSearchQuery}
                onChange={(e) => setMemberSearchQuery(e.target.value)}
              />

              <div className="member-picker-list">
                {candidateUsersForCreate.map((u) => {
                  const isChecked = selectedMemberUsernames.includes(u.username);
                  return (
                    <button
                      key={u.id}
                      type="button"
                      className={`member-pick-row ${isChecked ? 'selected' : ''}`}
                      onClick={() => handleToggleSelectMember(u.username)}
                    >
                      <span>@{u.username}</span>
                      <span className="pick-badge">{isChecked ? 'Added' : 'Select'}</span>
                    </button>
                  );
                })}
              </div>

              <button type="submit" className="modal-submit">
                Create Community
              </button>
            </form>
          </div>
        </div>
      )}

      {/* Creator-Only Add Member Modal */}
      {showAddMemberModal && activeConversation && (
        <div className="modal-overlay">
          <div className="modal-box">
            <div className="modal-header">
              <span>Add members to #{activeConversation.name}</span>
              <button
                type="button"
                className="icon-button"
                onClick={() => setShowAddMemberModal(false)}
              >
                <X size={18} />
              </button>
            </div>
            <div className="modal-form">
              <input
                type="text"
                maxLength={LIMITS.SEARCH_QUERY_MAX}
                placeholder="Search by username..."
                value={addMemberSearch}
                onChange={(e) => setAddMemberSearch(e.target.value)}
              />

              <div className="member-picker-list">
                {candidateUsersForAddMember.length === 0 ? (
                  <div className="dm-empty-hint">No matching users to add</div>
                ) : (
                  candidateUsersForAddMember.map((u) => (
                    <div key={u.id} className="member-pick-row">
                      <span>@{u.username}</span>
                      <button
                        type="button"
                        className="pill-action-btn"
                        onClick={() => handleCreatorAddMember(u.username)}
                      >
                        Add
                      </button>
                    </div>
                  ))
                )}
              </div>

              <div className="current-members-line">
                Members: {activeConversation.participantUsernames.map((u) => `@${u}`).join(', ')}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
export default App;
