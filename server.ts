import express from 'express';
import path from 'path';
import crypto from 'crypto';
import { createServer as createViteServer } from 'vite';
import {
  Database,
  hashPassword,
  generateOTP,
  generateAccountNo,
  Customer,
  Transaction,
  Notification,
  ChatMessage,
  Beneficiary,
  LoginLog,
  OTPCode,
  Admin
} from './server/db.js';

// Define session store in memory
const SESSIONS = new Map<string, { userId: string; role: 'customer' | 'admin' }>();

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json({ limit: '10mb' }));

  // Helper middleware to log actions
  function logLogin(userId: string, username: string, role: 'customer' | 'admin', req: express.Request, status: 'Success' | 'Failed') {
    const db = Database.load();
    const log: LoginLog = {
      id: `log-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      userId,
      username,
      role,
      ipAddress: (req.headers['x-forwarded-for'] as string) || req.socket.remoteAddress || '127.0.0.1',
      userAgent: req.headers['user-agent'] || 'Unknown',
      status,
      createdAt: new Date().toISOString()
    };
    db.loginLogs.unshift(log);
    Database.save(db);
  }

  function logAudit(userId: string, username: string, role: 'customer' | 'admin' | 'system', action: string, details: string) {
    const db = Database.load();
    const log = {
      id: `audit-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      userId,
      username,
      role,
      action,
      details,
      createdAt: new Date().toISOString()
    };
    if (!db.auditLogs) db.auditLogs = [];
    db.auditLogs.unshift(log);
    Database.save(db);
  }

  // Authentication Middleware
  function authMiddleware(role?: 'customer' | 'admin') {
    return (req: any, res: express.Response, next: express.NextFunction) => {
      const authHeader = req.headers.authorization;
      if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Unauthorized: Access token is missing' });
      }
      const token = authHeader.substring(7);
      const session = SESSIONS.get(token);
      if (!session) {
        return res.status(401).json({ error: 'Unauthorized: Session expired or invalid' });
      }
      if (role && session.role !== role) {
        return res.status(403).json({ error: 'Forbidden: Access denied' });
      }
      req.userId = session.userId;
      req.userRole = session.role;
      next();
    };
  }

  // ==========================================
  // AUTHENTICATION API ROUTES
  // ==========================================

  // Initiate Registration (Step 1: Check fields and Send OTP)
  app.post('/api/auth/register-init', (req, res) => {
    const { firstName, lastName, username, email, phone, country, address, dob, password } = req.body;

    if (!firstName || !lastName || !username || !email || !phone || !password) {
      return res.status(400).json({ error: 'Please fill in all required fields' });
    }

    const db = Database.load();

    // Check unique username
    const existingUsername = db.customers.find(c => c.username.toLowerCase() === username.toLowerCase());
    if (existingUsername) {
      return res.status(400).json({ error: 'Username is already taken' });
    }

    // Check unique email
    const existingEmail = db.customers.find(c => c.email.toLowerCase() === email.toLowerCase());
    if (existingEmail) {
      return res.status(400).json({ error: 'Email address is already registered' });
    }

    // Generate OTP for registration
    const otp = generateOTP();
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString(); // 10 minutes

    const otpRecord: OTPCode = {
      id: `otp-${Date.now()}`,
      email: email.toLowerCase(),
      code: otp,
      purpose: 'registration',
      isUsed: false,
      expiresAt,
      createdAt: new Date().toISOString()
    };

    db.otpCodes.push(otpRecord);
    Database.save(db);

    console.log(`[SMTP-SIMULATOR] Sent Registration OTP Code [ ${otp} ] to email: ${email}`);

    // Return the OTP in the API response ONLY for demo/testing convenience so they don't look at logs
    return res.json({
      message: 'OTP Code sent successfully',
      email: email.toLowerCase(),
      simulatedOtp: otp // Displayed for direct copy-paste convenience in this portfolio build
    });
  });

  // Verify Registration & Complete Signup (Step 2)
  app.post('/api/auth/register-verify', (req, res) => {
    const { firstName, lastName, username, email, phone, country, address, dob, password, otpCode, profilePic, accountType } = req.body;

    if (!email || !otpCode) {
      return res.status(400).json({ error: 'Email and verification code are required' });
    }

    const db = Database.load();

    // Validate OTP code
    const otpRecordIndex = db.otpCodes.findIndex(
      o => o.email.toLowerCase() === email.toLowerCase() &&
           o.code === otpCode &&
           o.purpose === 'registration' &&
           !o.isUsed &&
           new Date(o.expiresAt) > new Date()
    );

    if (otpRecordIndex === -1) {
      return res.status(400).json({ error: 'Invalid, expired, or already used OTP code' });
    }

    // Mark OTP as used
    db.otpCodes[otpRecordIndex].isUsed = true;

    // Check unique username/email again just in case of parallel signups
    if (db.customers.find(c => c.username.toLowerCase() === username.toLowerCase()) ||
        db.customers.find(c => c.email.toLowerCase() === email.toLowerCase())) {
      Database.save(db);
      return res.status(400).json({ error: 'Account username or email was registered by another session' });
    }

    // Create custom checking/savings account
    const accType = accountType || 'Checking';
    const accountNo = generateAccountNo(accType);
    const customerId = `cust-${Date.now()}`;

    const newCustomer: Customer = {
      id: customerId,
      firstName,
      lastName,
      username: username.toLowerCase(),
      email: email.toLowerCase(),
      phone,
      country: country || 'United States',
      address: address || 'Not Provided',
      dob: dob || '1990-01-01',
      passwordHash: hashPassword(password),
      profilePic: profilePic || 'https://images.unsplash.com/photo-1535713875002-d1d0cf377fde?w=150&auto=format&fit=crop&q=80',
      accountNo,
      accountType: accType,
      balance: 1000.00, // Initial sign-up bonus
      availableBalance: 1000.00,
      isFrozen: false,
      isSuspended: false,
      createdAt: new Date().toISOString()
    };

    // Add initial signup bonus transaction
    const initialTx: Transaction = {
      id: `tx-${Date.now()}`,
      customerId,
      customerName: `${firstName} ${lastName}`,
      type: 'Deposit',
      amount: 1000.00,
      status: 'Completed',
      description: 'Global Trust Bank Account Registration Bonus',
      reference: `BONUS-${Math.floor(100000 + Math.random() * 900000)}`,
      receiptId: `REC-${Math.floor(10000 + Math.random() * 90000)}-TX`,
      createdAt: new Date().toISOString()
    };

    // Add welcome notification
    const welcomeNotif: Notification = {
      id: `notif-${Date.now()}`,
      customerId,
      title: 'Balance Funded!',
      message: `Welcome to Global Trust Bank! We have credited your ${accType} account (${accountNo}) with a $1,000.00 signup bonus. Enjoy exploring.`,
      type: 'success',
      isRead: false,
      createdAt: new Date().toISOString()
    };

    const isUsernameAdmin = username.toLowerCase() === 'admin' || username.toLowerCase().includes('admin');
    const isEmailAdmin = email.toLowerCase().includes('admin');
    if (isUsernameAdmin || isEmailAdmin) {
      const adminId = `admin-${Date.now()}`;
      const newAdmin: Admin = {
        id: adminId,
        username: username.toLowerCase(),
        passwordHash: hashPassword(password),
        createdAt: new Date().toISOString()
      };
      db.admins.push(newAdmin);
    }

    db.customers.push(newCustomer);
    db.transactions.unshift(initialTx);
    db.notifications.unshift(welcomeNotif);
    Database.save(db);

    // Auto log in customer
    const sessionToken = crypto.randomBytes(16).toString('hex');
    SESSIONS.set(sessionToken, { userId: customerId, role: 'customer' });

    logLogin(customerId, username, 'customer', req, 'Success');

    return res.json({
      message: 'Registration successful! Welcome aboard.',
      token: sessionToken,
      customer: {
        id: newCustomer.id,
        firstName: newCustomer.firstName,
        lastName: newCustomer.lastName,
        username: newCustomer.username,
        email: newCustomer.email,
        accountNo: newCustomer.accountNo,
        accountType: newCustomer.accountType,
        balance: newCustomer.balance,
        profilePic: newCustomer.profilePic
      }
    });
  });

  // Login Endpoint (Handles both admin and customer)
  app.post('/api/auth/login', (req, res) => {
    const { loginInput, password } = req.body; // loginInput can be username or email

    if (!loginInput || !password) {
      return res.status(400).json({ error: 'Please enter both login identifier and password' });
    }

    const db = Database.load();
    const cleanInput = loginInput.toLowerCase().trim();

    // Check if logging in as Admin
    const adminRecord = db.admins.find(a => a.username.toLowerCase() === cleanInput);
    if (adminRecord) {
      if (hashPassword(password) === adminRecord.passwordHash) {
        const sessionToken = crypto.randomBytes(16).toString('hex');
        SESSIONS.set(sessionToken, { userId: adminRecord.id, role: 'admin' });
        logLogin(adminRecord.id, adminRecord.username, 'admin', req, 'Success');
        return res.json({
          message: 'Admin login successful',
          token: sessionToken,
          role: 'admin',
          user: {
            id: adminRecord.id,
            username: adminRecord.username
          }
        });
      } else {
        logLogin('unknown', adminRecord.username, 'admin', req, 'Failed');
        return res.status(400).json({ error: 'Invalid administrative password' });
      }
    }

    // Search for Customer
    const customer = db.customers.find(
      c => c.username.toLowerCase() === cleanInput || c.email.toLowerCase() === cleanInput
    );

    if (!customer) {
      return res.status(400).json({ error: 'Account username or email not found' });
    }

    // Verify Password Hash
    if (hashPassword(password) !== customer.passwordHash) {
      logLogin(customer.id, customer.username, 'customer', req, 'Failed');
      return res.status(400).json({ error: 'Invalid account password' });
    }

    // Check suspension
    if (customer.isSuspended) {
      logLogin(customer.id, customer.username, 'customer', req, 'Failed');
      return res.status(403).json({ error: 'Your account is suspended. Please contact bank administration.' });
    }

    // Success login
    const sessionToken = crypto.randomBytes(16).toString('hex');
    SESSIONS.set(sessionToken, { userId: customer.id, role: 'customer' });

    logLogin(customer.id, customer.username, 'customer', req, 'Success');

    // Send security alert notification
    const loginAlert: Notification = {
      id: `notif-${Date.now()}`,
      customerId: customer.id,
      title: 'Successful Security Log-In',
      message: `A new session was authenticated for your profile on ${new Date().toLocaleString()} from IP ${req.socket.remoteAddress || '127.0.0.1'}.`,
      type: 'info',
      isRead: false,
      createdAt: new Date().toISOString()
    };
    db.notifications.unshift(loginAlert);
    Database.save(db);

    return res.json({
      message: 'Login successful',
      token: sessionToken,
      role: 'customer',
      user: {
        id: customer.id,
        firstName: customer.firstName,
        lastName: customer.lastName,
        username: customer.username,
        email: customer.email,
        accountNo: customer.accountNo,
        accountType: customer.accountType,
        balance: customer.balance,
        profilePic: customer.profilePic,
        isFrozen: customer.isFrozen
      }
    });
  });

  // Forgot Password (Step 1: Init & Send OTP)
  app.post('/api/auth/forgot-password-init', (req, res) => {
    const { email } = req.body;
    if (!email) {
      return res.status(400).json({ error: 'Email address is required' });
    }

    const db = Database.load();
    const customer = db.customers.find(c => c.email.toLowerCase() === email.toLowerCase());

    if (!customer) {
      return res.status(400).json({ error: 'No user found with this email address' });
    }

    const otp = generateOTP();
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();

    const otpRecord: OTPCode = {
      id: `otp-${Date.now()}`,
      email: email.toLowerCase(),
      code: otp,
      purpose: 'reset',
      isUsed: false,
      expiresAt,
      createdAt: new Date().toISOString()
    };

    db.otpCodes.push(otpRecord);
    Database.save(db);

    console.log(`[SMTP-SIMULATOR] Sent Password Reset OTP Code [ ${otp} ] to email: ${email}`);

    return res.json({
      message: 'Reset OTP Code dispatched',
      email: email.toLowerCase(),
      simulatedOtp: otp // Displayed for testing convenience
    });
  });

  // Forgot Password (Step 2: Verify & Reset)
  app.post('/api/auth/forgot-password-verify', (req, res) => {
    const { email, otpCode, newPassword } = req.body;

    if (!email || !otpCode || !newPassword) {
      return res.status(400).json({ error: 'Please fulfill all reset parameters' });
    }

    const db = Database.load();

    const otpRecordIndex = db.otpCodes.findIndex(
      o => o.email.toLowerCase() === email.toLowerCase() &&
           o.code === otpCode &&
           o.purpose === 'reset' &&
           !o.isUsed &&
           new Date(o.expiresAt) > new Date()
    );

    if (otpRecordIndex === -1) {
      return res.status(400).json({ error: 'Invalid or expired OTP code' });
    }

    const customerIndex = db.customers.findIndex(c => c.email.toLowerCase() === email.toLowerCase());
    if (customerIndex === -1) {
      return res.status(400).json({ error: 'User mapping lost' });
    }

    // Save used OTP
    db.otpCodes[otpRecordIndex].isUsed = true;

    // Reset password
    db.customers[customerIndex].passwordHash = hashPassword(newPassword);

    // Create notification
    const alert: Notification = {
      id: `notif-${Date.now()}`,
      customerId: db.customers[customerIndex].id,
      title: 'Password Successfully Reset',
      message: 'Your account security credentials were changed. If this was not you, lock your profile immediately.',
      type: 'alert',
      isRead: false,
      createdAt: new Date().toISOString()
    };

    db.notifications.unshift(alert);
    Database.save(db);

    return res.json({ message: 'Your password was reset successfully. Try logging in now.' });
  });

  // Logout Endpoints
  app.post('/api/auth/logout', (req, res) => {
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const token = authHeader.substring(7);
      SESSIONS.delete(token);
    }
    return res.json({ message: 'Session logged out' });
  });


  // ==========================================
  // CUSTOMER DASHBOARD & OPERATIONS
  // ==========================================

  // Get current customer profile details
  app.get('/api/customer/profile', authMiddleware('customer'), (req: any, res) => {
    const db = Database.load();
    const customer = db.customers.find(c => c.id === req.userId);
    if (!customer) return res.status(404).json({ error: 'Customer not found' });

    // Exclude password hash
    const { passwordHash, ...safeCustomer } = customer;
    return res.json(safeCustomer);
  });

  // Edit current profile info
  app.put('/api/customer/profile', authMiddleware('customer'), (req: any, res) => {
    const { firstName, lastName, phone, address, country, profilePic } = req.body;

    const db = Database.load();
    const index = db.customers.findIndex(c => c.id === req.userId);
    if (index === -1) return res.status(404).json({ error: 'Customer not found' });

    db.customers[index].firstName = firstName || db.customers[index].firstName;
    db.customers[index].lastName = lastName || db.customers[index].lastName;
    db.customers[index].phone = phone || db.customers[index].phone;
    db.customers[index].address = address || db.customers[index].address;
    db.customers[index].country = country || db.customers[index].country;
    db.customers[index].profilePic = profilePic || db.customers[index].profilePic;

    Database.save(db);
    return res.json({ message: 'Profile updated successfully', customer: db.customers[index] });
  });

  // Change password inside dashboard
  app.put('/api/customer/change-password', authMiddleware('customer'), (req: any, res) => {
    const { currentPassword, newPassword } = req.body;

    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: 'Missing current or new password values' });
    }

    const db = Database.load();
    const index = db.customers.findIndex(c => c.id === req.userId);
    if (index === -1) return res.status(404).json({ error: 'Customer not found' });

    if (hashPassword(currentPassword) !== db.customers[index].passwordHash) {
      return res.status(400).json({ error: 'Current password provided is incorrect' });
    }

    db.customers[index].passwordHash = hashPassword(newPassword);

    const alert: Notification = {
      id: `notif-${Date.now()}`,
      customerId: req.userId,
      title: 'Security Password Change',
      message: 'Your account password was updated from the profile settings tab.',
      type: 'info',
      isRead: false,
      createdAt: new Date().toISOString()
    };
    db.notifications.unshift(alert);

    Database.save(db);
    return res.json({ message: 'Password updated successfully' });
  });

  // Get current customer transactions
  app.get('/api/customer/transactions', authMiddleware('customer'), (req: any, res) => {
    const db = Database.load();
    const transactions = db.transactions.filter(t => t.customerId === req.userId);
    return res.json(transactions);
  });

  // Demo Deposit Option
  app.post('/api/customer/deposit', authMiddleware('customer'), (req: any, res) => {
    const { amount, description } = req.body;
    const depAmt = parseFloat(amount);

    if (isNaN(depAmt) || depAmt <= 0) {
      return res.status(400).json({ error: 'Please specify a valid deposit amount' });
    }

    const db = Database.load();
    const index = db.customers.findIndex(c => c.id === req.userId);
    if (index === -1) return res.status(404).json({ error: 'Customer not found' });

    const customer = db.customers[index];
    if (customer.isSuspended) return res.status(403).json({ error: 'Your profile is suspended' });

    // Update balances
    db.customers[index].balance += depAmt;
    db.customers[index].availableBalance += depAmt;

    // Create Tx
    const depositTx: Transaction = {
      id: `tx-${Date.now()}`,
      customerId: req.userId,
      customerName: `${customer.firstName} ${customer.lastName}`,
      type: 'Deposit',
      amount: depAmt,
      status: 'Completed',
      description: description || 'Online Check Deposit',
      reference: `DEP-${Math.floor(100000 + Math.random() * 900000)}`,
      receiptId: `REC-${Math.floor(10000 + Math.random() * 90000)}-TX`,
      createdAt: new Date().toISOString()
    };

    // Notification
    const notif: Notification = {
      id: `notif-${Date.now()}`,
      customerId: req.userId,
      title: 'Account Credit Alert',
      message: `A credit of $${depAmt.toLocaleString(undefined, { minimumFractionDigits: 2 })} was processed into account ${customer.accountNo}. New balance: $${db.customers[index].balance.toLocaleString(undefined, { minimumFractionDigits: 2 })}.`,
      type: 'success',
      isRead: false,
      createdAt: new Date().toISOString()
    };

    db.transactions.unshift(depositTx);
    db.notifications.unshift(notif);
    Database.save(db);

    return res.json({ message: 'Deposit was completed successfully!', transaction: depositTx, newBalance: db.customers[index].balance });
  });

  // Demo Withdraw Option
  app.post('/api/customer/withdraw', authMiddleware('customer'), (req: any, res) => {
    const { amount, description } = req.body;
    const wdAmt = parseFloat(amount);

    if (isNaN(wdAmt) || wdAmt <= 0) {
      return res.status(400).json({ error: 'Please specify a valid withdrawal amount' });
    }

    const db = Database.load();
    const index = db.customers.findIndex(c => c.id === req.userId);
    if (index === -1) return res.status(404).json({ error: 'Customer not found' });

    const customer = db.customers[index];
    if (customer.isSuspended) return res.status(403).json({ error: 'Your profile is suspended' });
    if (customer.isFrozen) return res.status(403).json({ error: 'Your banking account has been frozen by administration. Outgoing transactions blocked.' });

    if (customer.availableBalance < wdAmt) {
      return res.status(400).json({ error: 'Insufficient available funds to complete this withdrawal' });
    }

    // Update balances
    db.customers[index].balance -= wdAmt;
    db.customers[index].availableBalance -= wdAmt;

    // Create Tx
    const withdrawTx: Transaction = {
      id: `tx-${Date.now()}`,
      customerId: req.userId,
      customerName: `${customer.firstName} ${customer.lastName}`,
      type: 'Withdraw',
      amount: wdAmt,
      status: 'Completed',
      description: description || 'ATM Withdrawal',
      reference: `WD-${Math.floor(100000 + Math.random() * 900000)}`,
      receiptId: `REC-${Math.floor(10000 + Math.random() * 90000)}-TX`,
      createdAt: new Date().toISOString()
    };

    // Notification
    const notif: Notification = {
      id: `notif-${Date.now()}`,
      customerId: req.userId,
      title: 'Account Debit Alert',
      message: `A debit of $${wdAmt.toLocaleString(undefined, { minimumFractionDigits: 2 })} was processed from account ${customer.accountNo}. Available balance: $${db.customers[index].availableBalance.toLocaleString(undefined, { minimumFractionDigits: 2 })}.`,
      type: 'alert',
      isRead: false,
      createdAt: new Date().toISOString()
    };

    db.transactions.unshift(withdrawTx);
    db.notifications.unshift(notif);
    Database.save(db);

    return res.json({ message: 'Withdrawal was completed successfully!', transaction: withdrawTx, newBalance: db.customers[index].balance });
  });

  // Get current beneficiaries
  app.get('/api/customer/beneficiaries', authMiddleware('customer'), (req: any, res) => {
    const db = Database.load();
    const list = db.beneficiaries.filter(b => b.customerId === req.userId);
    return res.json(list);
  });

  // Add beneficiary
  app.post('/api/customer/beneficiaries', authMiddleware('customer'), (req: any, res) => {
    const { name, accountNo, bankName, routingNo } = req.body;

    if (!name || !accountNo || !bankName) {
      return res.status(400).json({ error: 'Beneficiary name, account number, and bank name are required' });
    }

    const db = Database.load();
    // Prevent duplicate routing/account for same user
    const exists = db.beneficiaries.find(b => b.customerId === req.userId && b.accountNo === accountNo);
    if (exists) {
      return res.status(400).json({ error: 'Beneficiary with this account number is already registered' });
    }

    const item: Beneficiary = {
      id: `ben-${Date.now()}`,
      customerId: req.userId,
      name,
      accountNo,
      bankName,
      routingNo: routingNo || '000000000',
      createdAt: new Date().toISOString()
    };

    db.beneficiaries.push(item);
    Database.save(db);

    return res.json({ message: 'Beneficiary registered successfully', beneficiary: item });
  });

  // Delete beneficiary
  app.delete('/api/customer/beneficiaries/:id', authMiddleware('customer'), (req: any, res) => {
    const db = Database.load();
    const index = db.beneficiaries.findIndex(b => b.id === req.params.id && b.customerId === req.userId);
    if (index === -1) return res.status(404).json({ error: 'Beneficiary not mapped' });

    db.beneficiaries.splice(index, 1);
    Database.save(db);

    return res.json({ message: 'Beneficiary successfully removed' });
  });

  // Transfer Step 1: Initiate (Validate and enter Pending Verification)
  app.post('/api/customer/transfer-init', authMiddleware('customer'), (req: any, res) => {
    const { beneficiaryName, beneficiaryAccount, bankName, amount, description } = req.body;
    const xferAmt = parseFloat(amount);

    if (!beneficiaryName || !beneficiaryAccount || isNaN(xferAmt) || xferAmt <= 0) {
      return res.status(400).json({ error: 'Please supply a complete beneficiary specification and transfer amount' });
    }

    const db = Database.load();
    const customer = db.customers.find(c => c.id === req.userId);
    if (!customer) return res.status(404).json({ error: 'Customer not found' });

    if (customer.isSuspended) return res.status(403).json({ error: 'Your profile is suspended' });
    if (customer.isFrozen) return res.status(403).json({ error: 'Your account is frozen. Outgoing transfers are blocked.' });

    if (customer.availableBalance < xferAmt) {
      return res.status(400).json({ error: 'Insufficient funds available to complete this transfer' });
    }

    // Generate Transfer Step 1 OTP code
    const otp = generateOTP();
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString(); // 5 minutes expiry

    const verificationRecord = {
      id: `xfer-${Date.now()}`,
      customerId: req.userId,
      customerName: `${customer.firstName} ${customer.lastName}`,
      customerAccountNo: customer.accountNo,
      beneficiaryName,
      beneficiaryAccount,
      bankName: bankName || 'Global Trust Bank',
      amount: xferAmt,
      description: description || `Transfer to ${beneficiaryName}`,
      status: 'Pending' as const,
      currentStep: 1 as const,
      otpCode: otp,
      otpExpiresAt: expiresAt,
      otpAttempts: 0,
      createdAt: new Date().toISOString()
    };

    if (!db.transferVerifications) db.transferVerifications = [];
    db.transferVerifications.push(verificationRecord);

    logAudit(req.userId, customer.username, 'customer', 'Transfer Step 1 Initiated', `Initiated transfer of $${xferAmt} to ${beneficiaryName}. Step 1 OTP generated.`);
    Database.save(db);

    console.log(`[SMTP-SIMULATOR] Transfer OTP Code [ ${otp} ] registered for Transfer ID: ${verificationRecord.id}`);

    return res.json({
      message: 'Transfer request submitted. Please contact customer support or your account manager for your verification code.',
      transferId: verificationRecord.id
    });
  });

  // Transfer Step 2: Verify & Step-up / Execute
  app.post('/api/customer/transfer-verify', authMiddleware('customer'), (req: any, res) => {
    const { transferId, otpCode } = req.body;

    if (!transferId || !otpCode) {
      return res.status(400).json({ error: 'Incomplete parameters for verification' });
    }

    const db = Database.load();
    const vIndex = db.transferVerifications.findIndex(v => v.id === transferId && v.customerId === req.userId);
    if (vIndex === -1) {
      return res.status(404).json({ error: 'Transfer request not found' });
    }

    const verification = db.transferVerifications[vIndex];
    const customer = db.customers.find(c => c.id === req.userId);
    const username = customer ? customer.username : 'customer';

    if (verification.status === 'Locked') {
      return res.status(400).json({ error: 'This transfer has been locked due to too many failed verification attempts. Please contact bank support.' });
    }
    if (verification.status === 'Completed') {
      return res.status(400).json({ error: 'This transfer has already been completed.' });
    }
    if (verification.status === 'Rejected') {
      return res.status(400).json({ error: 'This transfer has been rejected.' });
    }

    // Check expiration (5 minutes)
    if (new Date() > new Date(verification.otpExpiresAt)) {
      return res.status(400).json({ error: 'Verification code has expired. Please contact support or your account manager to regenerate your OTP.' });
    }

    // Check OTP
    if (verification.otpCode !== otpCode) {
      const newAttempts = verification.otpAttempts + 1;
      db.transferVerifications[vIndex].otpAttempts = newAttempts;

      if (newAttempts >= 3) {
        db.transferVerifications[vIndex].status = 'Locked';
        logAudit(req.userId, username, 'customer', 'Transfer Locked', `Transfer ${transferId} locked after 3 failed attempts at step ${verification.currentStep}`);
        Database.save(db);
        return res.status(400).json({ error: 'Maximum verification attempts exceeded. This transfer is now locked. Please contact customer support.' });
      } else {
        logAudit(req.userId, username, 'customer', 'Transfer OTP Failed', `Failed OTP attempt for transfer ${transferId} step ${verification.currentStep} (${newAttempts}/3 attempts)`);
        Database.save(db);
        return res.status(400).json({ error: `Incorrect verification code. ${3 - newAttempts} attempts remaining.` });
      }
    }

    // Code is correct! Proceed to next step
    const currentStep = verification.currentStep;

    if (currentStep === 1) {
      // Step 1 correct -> Generate 2nd OTP
      const nextOtp = generateOTP();
      db.transferVerifications[vIndex].currentStep = 2;
      db.transferVerifications[vIndex].otpCode = nextOtp;
      db.transferVerifications[vIndex].otpAttempts = 0;
      db.transferVerifications[vIndex].otpExpiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString();

      logAudit(req.userId, username, 'customer', 'Transfer Step 1 Cleared', `Successfully verified Step 1. Step 2 OTP generated.`);
      Database.save(db);

      return res.json({
        success: true,
        message: 'First verification code accepted. Please contact support or your manager to obtain your second verification code.',
        currentStep: 2
      });
    } else if (currentStep === 2) {
      // Step 2 correct -> Generate 3rd OTP
      const nextOtp = generateOTP();
      db.transferVerifications[vIndex].currentStep = 3;
      db.transferVerifications[vIndex].otpCode = nextOtp;
      db.transferVerifications[vIndex].otpAttempts = 0;
      db.transferVerifications[vIndex].otpExpiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString();

      logAudit(req.userId, username, 'customer', 'Transfer Step 2 Cleared', `Successfully verified Step 2. Step 3 OTP generated.`);
      Database.save(db);

      return res.json({
        success: true,
        message: 'Second verification code accepted. Please contact support or your manager to obtain your third and final verification code.',
        currentStep: 3
      });
    } else {
      // Step 3 correct -> Complete transfer!
      const senderIndex = db.customers.findIndex(c => c.id === req.userId);
      if (senderIndex === -1) return res.status(404).json({ error: 'Sender account not found.' });

      const sender = db.customers[senderIndex];
      const amount = verification.amount;

      if (sender.availableBalance < amount) {
        return res.status(400).json({ error: 'Insufficient funds available to complete this transfer.' });
      }

      // Deduct funds
      db.customers[senderIndex].balance -= amount;
      db.customers[senderIndex].availableBalance -= amount;

      // Complete verification status
      db.transferVerifications[vIndex].status = 'Completed';

      const refNo = `XFER-${Math.floor(100000 + Math.random() * 900000)}`;
      const receiptId = `REC-${Math.floor(10000 + Math.random() * 90000)}-TX`;

      // Create 'Transfer Out' transaction
      const outTx: Transaction = {
        id: `tx-${Date.now()}-out`,
        customerId: req.userId,
        customerName: `${sender.firstName} ${sender.lastName}`,
        type: 'Transfer Out',
        amount: amount,
        status: 'Completed',
        description: verification.description,
        reference: refNo,
        beneficiaryName: verification.beneficiaryName,
        beneficiaryAccount: verification.beneficiaryAccount,
        receiptId,
        createdAt: new Date().toISOString()
      };
      db.transactions.unshift(outTx);

      // Add notification for sender
      db.notifications.unshift({
        id: `notif-${Date.now()}`,
        customerId: req.userId,
        title: 'Transfer Completed',
        message: `Your transfer of $${amount.toLocaleString()} to ${verification.beneficiaryName} has been successfully executed. Ref: ${refNo}.`,
        type: 'success',
        isRead: false,
        createdAt: new Date().toISOString()
      });

      // Check if beneficiary is internal
      const internalBenIdx = db.customers.findIndex(
        c => c.accountNo.toLowerCase() === verification.beneficiaryAccount.toLowerCase() ||
             `GTB-${c.accountNo}`.toLowerCase() === verification.beneficiaryAccount.toLowerCase()
      );

      if (internalBenIdx !== -1 && verification.bankName.toLowerCase().includes('trust')) {
        const receiver = db.customers[internalBenIdx];
        db.customers[internalBenIdx].balance += amount;
        db.customers[internalBenIdx].availableBalance += amount;

        // Create 'Transfer In' transaction
        const inTx: Transaction = {
          id: `tx-${Date.now()}-in`,
          customerId: receiver.id,
          customerName: `${receiver.firstName} ${receiver.lastName}`,
          type: 'Transfer In',
          amount: amount,
          status: 'Completed',
          description: `Transfer from ${sender.firstName} ${sender.lastName}`,
          reference: refNo,
          receiptId,
          createdAt: new Date().toISOString()
        };
        db.transactions.unshift(inTx);

        // Notify receiver
        db.notifications.unshift({
          id: `notif-${Date.now()}-rec`,
          customerId: receiver.id,
          title: 'Incoming Bank Transfer',
          message: `Your account received a credit of $${amount.toLocaleString()} from ${sender.firstName} ${sender.lastName}. Ref: ${refNo}.`,
          type: 'success',
          isRead: false,
          createdAt: new Date().toISOString()
        });
      }

      // Notify admin (via internal system announcement/notification queue)
      db.notifications.unshift({
        id: `notif-${Date.now()}-admin`,
        customerId: 'all',
        title: 'Security Alert: Authorized Transfer Execution',
        message: `A transfer of $${amount.toLocaleString()} from ${sender.firstName} ${sender.lastName} to ${verification.beneficiaryName} was completed after successfully completing all 3 verification steps.`,
        type: 'info',
        isRead: false,
        createdAt: new Date().toISOString()
      });

      logAudit(req.userId, username, 'customer', 'Transfer Completed', `Transfer ${transferId} of $${amount} successfully executed.`);
      Database.save(db);

      return res.json({
        success: true,
        message: 'Transfer completed successfully!',
        currentStep: 4,
        transaction: outTx,
        newBalance: db.customers[senderIndex].balance
      });
    }
  });

  // Notifications API
  app.get('/api/customer/notifications', authMiddleware('customer'), (req: any, res) => {
    const db = Database.load();
    const userNotifs = db.notifications.filter(n => n.customerId === req.userId || n.customerId === 'all');
    return res.json(userNotifs);
  });

  app.post('/api/customer/notifications/read', authMiddleware('customer'), (req: any, res) => {
    const db = Database.load();
    db.notifications.forEach((n, idx) => {
      if (n.customerId === req.userId || n.customerId === 'all') {
        db.notifications[idx].isRead = true;
      }
    });
    Database.save(db);
    return res.json({ message: 'All notifications marked as read' });
  });

  app.delete('/api/customer/notifications/:id', authMiddleware('customer'), (req: any, res) => {
    const db = Database.load();
    const index = db.notifications.findIndex(n => n.id === req.params.id && (n.customerId === req.userId || n.customerId === 'all'));
    if (index !== -1) {
      db.notifications.splice(index, 1);
      Database.save(db);
    }
    return res.json({ message: 'Notification removed' });
  });


  // ==========================================
  // CHAT ENDPOINTS (REAL-TIME POLLING)
  // ==========================================

  // Customer Chat: Get history
  app.get('/api/chat/messages', authMiddleware('customer'), (req: any, res) => {
    const db = Database.load();
    const history = db.chatMessages.filter(m => m.customerId === req.userId);
    return res.json(history);
  });

  // Customer Chat: Send message
  app.post('/api/chat/messages', authMiddleware('customer'), (req: any, res) => {
    const { message } = req.body;
    if (!message || message.trim() === '') {
      return res.status(400).json({ error: 'Message cannot be empty' });
    }

    const db = Database.load();
    const chat: ChatMessage = {
      id: `chat-${Date.now()}`,
      customerId: req.userId,
      senderRole: 'customer',
      message: message.trim(),
      isRead: false,
      createdAt: new Date().toISOString()
    };

    db.chatMessages.push(chat);
    Database.save(db);

    return res.json(chat);
  });


  // ==========================================
  // CUSTOMER EXTENSIONS: LOANS, CARDS, & BENEFICIARIES
  // ==========================================

  // Get customer loans
  app.get('/api/customer/loans', authMiddleware('customer'), (req: any, res) => {
    const db = Database.load();
    const userLoans = (db.loans || []).filter(l => l.customerId === req.userId);
    return res.json(userLoans);
  });

  // Apply for loan
  app.post('/api/customer/loans', authMiddleware('customer'), (req: any, res) => {
    const { type, amount, repaymentPeriod } = req.body;
    const loanAmt = parseFloat(amount);
    const period = parseInt(repaymentPeriod);

    if (!type || isNaN(loanAmt) || loanAmt <= 0 || isNaN(period) || period <= 0) {
      return res.status(400).json({ error: 'Please specify a valid loan type, amount, and repayment period' });
    }

    const db = Database.load();
    const customer = db.customers.find(c => c.id === req.userId);
    if (!customer) return res.status(404).json({ error: 'Customer not found' });

    // Calculate monthly payment: simple interest of 5% APY
    const totalRepay = loanAmt + (loanAmt * 0.05 * (period / 12));
    const monthlyPayment = parseFloat((totalRepay / period).toFixed(2));

    const newLoan = {
      id: `loan-${Date.now()}`,
      customerId: req.userId,
      customerName: `${customer.firstName} ${customer.lastName}`,
      type,
      amount: loanAmt,
      repaymentPeriod: period,
      monthlyPayment,
      outstandingBalance: loanAmt,
      status: 'Pending' as const,
      createdAt: new Date().toISOString()
    };

    if (!db.loans) db.loans = [];
    db.loans.push(newLoan);

    // Notify customer
    db.notifications.unshift({
      id: `notif-${Date.now()}`,
      customerId: req.userId,
      title: 'Loan Application Submitted',
      message: `Your application for a $${loanAmt.toLocaleString()} ${type} Loan has been submitted and is currently Pending review.`,
      type: 'info',
      isRead: false,
      createdAt: new Date().toISOString()
    });

    logAudit(req.userId, customer.username, 'customer', 'Loan Application', `Applied for $${loanAmt} ${type} Loan`);
    Database.save(db);

    return res.json({ message: 'Loan application submitted successfully!', loan: newLoan });
  });

  // Get customer card requests
  app.get('/api/customer/cards', authMiddleware('customer'), (req: any, res) => {
    const db = Database.load();
    const userCards = (db.cardRequests || []).filter(c => c.customerId === req.userId);
    return res.json(userCards);
  });

  // Request ATM Card
  app.post('/api/customer/cards', authMiddleware('customer'), (req: any, res) => {
    const { type, reason } = req.body;

    if (!type || (type === 'Replacement' && !reason)) {
      return res.status(400).json({ error: 'Please provide request type and replacement reason' });
    }

    const db = Database.load();
    const customer = db.customers.find(c => c.id === req.userId);
    if (!customer) return res.status(404).json({ error: 'Customer not found' });

    const newRequest = {
      id: `card-${Date.now()}`,
      customerId: req.userId,
      customerName: `${customer.firstName} ${customer.lastName}`,
      type,
      reason,
      status: 'Pending' as const,
      isBlocked: false,
      createdAt: new Date().toISOString()
    };

    if (!db.cardRequests) db.cardRequests = [];
    db.cardRequests.push(newRequest);

    // Notify customer
    db.notifications.unshift({
      id: `notif-${Date.now()}`,
      customerId: req.userId,
      title: 'ATM Card Request Filed',
      message: `Your request for a ${type} ATM/Debit card is Pending review.`,
      type: 'info',
      isRead: false,
      createdAt: new Date().toISOString()
    });

    logAudit(req.userId, customer.username, 'customer', 'Card Request', `Filed ${type} ATM card request`);
    Database.save(db);

    return res.json({ message: 'Card request filed successfully!', request: newRequest });
  });

  // Block/unblock ATM Card
  app.post('/api/customer/cards/:id/toggle-block', authMiddleware('customer'), (req: any, res) => {
    const db = Database.load();
    const cardIndex = db.cardRequests.findIndex(c => c.id === req.params.id && c.customerId === req.userId);
    if (cardIndex === -1) return res.status(404).json({ error: 'Card request not found' });

    const card = db.cardRequests[cardIndex];
    const nextBlocked = !card.isBlocked;
    db.cardRequests[cardIndex].isBlocked = nextBlocked;

    const customer = db.customers.find(c => c.id === req.userId);
    const username = customer ? customer.username : 'customer';

    // Notify customer
    db.notifications.unshift({
      id: `notif-${Date.now()}`,
      customerId: req.userId,
      title: nextBlocked ? 'ATM Card Blocked' : 'ATM Card Unblocked',
      message: `Your card ending in ${card.cardNumber ? card.cardNumber.slice(-4) : 'active'} has been successfully ${nextBlocked ? 'Blocked' : 'Unblocked'}.`,
      type: nextBlocked ? 'alert' : 'success',
      isRead: false,
      createdAt: new Date().toISOString()
    });

    logAudit(req.userId, username, 'customer', nextBlocked ? 'Card Block' : 'Card Unblock', `Toggled card block to ${nextBlocked}`);
    Database.save(db);

    return res.json({ message: `Card successfully ${nextBlocked ? 'blocked' : 'unblocked'}`, card: db.cardRequests[cardIndex] });
  });

  // Edit Beneficiary
  app.put('/api/customer/beneficiaries/:id', authMiddleware('customer'), (req: any, res) => {
    const { name, accountNo, bankName, routingNo } = req.body;
    if (!name || !accountNo || !bankName) {
      return res.status(400).json({ error: 'Beneficiary name, account number, and bank name are required' });
    }

    const db = Database.load();
    const bIndex = db.beneficiaries.findIndex(b => b.id === req.params.id && b.customerId === req.userId);
    if (bIndex === -1) return res.status(404).json({ error: 'Beneficiary not found' });

    db.beneficiaries[bIndex].name = name;
    db.beneficiaries[bIndex].accountNo = accountNo;
    db.beneficiaries[bIndex].bankName = bankName;
    db.beneficiaries[bIndex].routingNo = routingNo || '000000000';

    Database.save(db);
    return res.json({ message: 'Beneficiary updated successfully', beneficiary: db.beneficiaries[bIndex] });
  });


  // ==========================================
  // ADMINISTRATIVE API ROUTES (/api/admin/*)
  // ==========================================

  // Admin Dashboard Statistics
  app.get('/api/admin/statistics', authMiddleware('admin'), (req, res) => {
    const db = Database.load();

    const totalCustomers = db.customers.length;
    const totalBalances = db.customers.reduce((sum, c) => sum + c.balance, 0);
    const totalTransfers = db.transactions.filter(t => t.type === 'Transfer Out' || t.type === 'Transfer In').length;
    const pendingChats = db.chatMessages.filter(m => m.senderRole === 'customer' && !m.isRead).length;

    return res.json({
      totalCustomers,
      totalBalances,
      totalTransfers,
      pendingChats,
      recentTransactions: db.transactions.slice(0, 10),
      recentLogins: db.loginLogs.slice(0, 10)
    });
  });

  // Admin customers management
  app.get('/api/admin/customers', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    return res.json(db.customers);
  });

  // View specific user profile
  app.get('/api/admin/customers/:id', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    const customer = db.customers.find(c => c.id === req.params.id);
    if (!customer) return res.status(404).json({ error: 'Customer not found' });

    const transactions = db.transactions.filter(t => t.customerId === req.params.id);
    const logins = db.loginLogs.filter(l => l.userId === req.params.id);

    return res.json({ customer, transactions, logins });
  });

  // Edit customer details from admin
  app.put('/api/admin/customers/:id', authMiddleware('admin'), (req, res) => {
    const { firstName, lastName, email, phone, country, address, accountType } = req.body;

    const db = Database.load();
    const idx = db.customers.findIndex(c => c.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Customer not found' });

    db.customers[idx].firstName = firstName || db.customers[idx].firstName;
    db.customers[idx].lastName = lastName || db.customers[idx].lastName;
    db.customers[idx].email = email || db.customers[idx].email;
    db.customers[idx].phone = phone || db.customers[idx].phone;
    db.customers[idx].country = country || db.customers[idx].country;
    db.customers[idx].address = address || db.customers[idx].address;
    db.customers[idx].accountType = accountType || db.customers[idx].accountType;

    Database.save(db);
    return res.json({ message: 'Customer details updated by Admin', customer: db.customers[idx] });
  });

  // Freeze account
  app.post('/api/admin/customers/:id/freeze', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    const idx = db.customers.findIndex(c => c.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Customer not found' });

    db.customers[idx].isFrozen = true;

    // Send security warning
    const alert: Notification = {
      id: `notif-${Date.now()}`,
      customerId: req.params.id,
      title: 'Profile Frozen By Administrator',
      message: 'Your banking account outgoing privileges have been temporarily frozen. Outgoing transfers and withdrawals are blocked. Please consult customer care.',
      type: 'alert',
      isRead: false,
      createdAt: new Date().toISOString()
    };
    db.notifications.unshift(alert);

    Database.save(db);
    return res.json({ message: 'Customer account was successfully Frozen', customer: db.customers[idx] });
  });

  // Unfreeze account
  app.post('/api/admin/customers/:id/unfreeze', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    const idx = db.customers.findIndex(c => c.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Customer not found' });

    db.customers[idx].isFrozen = false;

    // Send notification
    const alert: Notification = {
      id: `notif-${Date.now()}`,
      customerId: req.params.id,
      title: 'Profile Unfrozen',
      message: 'Your account frozen status has been removed. Full transactional capabilities are restored.',
      type: 'success',
      isRead: false,
      createdAt: new Date().toISOString()
    };
    db.notifications.unshift(alert);

    Database.save(db);
    return res.json({ message: 'Customer account was successfully Unfrozen', customer: db.customers[idx] });
  });

  // Suspend account
  app.post('/api/admin/customers/:id/suspend', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    const idx = db.customers.findIndex(c => c.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Customer not found' });

    db.customers[idx].isSuspended = true;

    Database.save(db);
    return res.json({ message: 'Customer login was successfully Suspended', customer: db.customers[idx] });
  });

  // Activate account
  app.post('/api/admin/customers/:id/activate', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    const idx = db.customers.findIndex(c => c.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Customer not found' });

    db.customers[idx].isSuspended = false;

    Database.save(db);
    return res.json({ message: 'Customer account successfully Activated', customer: db.customers[idx] });
  });

  // Delete customer
  app.delete('/api/admin/customers/:id', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    const idx = db.customers.findIndex(c => c.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Customer not found' });

    // Remove customer
    db.customers.splice(idx, 1);
    // Purge associated transactions, beneficiaries, and messages for privacy
    db.transactions = db.transactions.filter(t => t.customerId !== req.params.id);
    db.beneficiaries = db.beneficiaries.filter(b => b.customerId !== req.params.id);
    db.chatMessages = db.chatMessages.filter(m => m.customerId !== req.params.id);
    db.notifications = db.notifications.filter(n => n.customerId !== req.params.id);

    Database.save(db);
    return res.json({ message: 'Customer account and related transactions permanently deleted from database' });
  });

  // Credit demo balance
  app.post('/api/admin/customers/:id/credit', authMiddleware('admin'), (req, res) => {
    const { amount, description } = req.body;
    const credAmt = parseFloat(amount);

    if (isNaN(credAmt) || credAmt <= 0) {
      return res.status(400).json({ error: 'Invalid credit amount specification' });
    }

    const db = Database.load();
    const idx = db.customers.findIndex(c => c.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Customer not found' });

    db.customers[idx].balance += credAmt;
    db.customers[idx].availableBalance += credAmt;

    const customer = db.customers[idx];

    // Log transaction
    const tx: Transaction = {
      id: `tx-${Date.now()}-credit`,
      customerId: customer.id,
      customerName: `${customer.firstName} ${customer.lastName}`,
      type: 'Deposit',
      amount: credAmt,
      status: 'Completed',
      description: description || 'Administrative Credit Adjustment',
      reference: `ADMIN-CR-${Math.floor(100000 + Math.random() * 900000)}`,
      receiptId: `REC-${Math.floor(10000 + Math.random() * 90000)}-TX`,
      createdAt: new Date().toISOString()
    };

    // Alert notif
    const alert: Notification = {
      id: `notif-${Date.now()}`,
      customerId: customer.id,
      title: 'Administrative Account Credit',
      message: `Your account was credited with $${credAmt.toLocaleString(undefined, { minimumFractionDigits: 2 })} by bank administration. Ref: ${tx.reference}.`,
      type: 'success',
      isRead: false,
      createdAt: new Date().toISOString()
    };

    db.transactions.unshift(tx);
    db.notifications.unshift(alert);

    Database.save(db);
    return res.json({ message: 'Account credited successfully', customer: db.customers[idx] });
  });

  // Debit demo balance
  app.post('/api/admin/customers/:id/debit', authMiddleware('admin'), (req, res) => {
    const { amount, description } = req.body;
    const debAmt = parseFloat(amount);

    if (isNaN(debAmt) || debAmt <= 0) {
      return res.status(400).json({ error: 'Invalid debit amount specification' });
    }

    const db = Database.load();
    const idx = db.customers.findIndex(c => c.id === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Customer not found' });

    db.customers[idx].balance -= debAmt;
    db.customers[idx].availableBalance -= debAmt;

    const customer = db.customers[idx];

    // Log transaction
    const tx: Transaction = {
      id: `tx-${Date.now()}-debit`,
      customerId: customer.id,
      customerName: `${customer.firstName} ${customer.lastName}`,
      type: 'Withdraw',
      amount: debAmt,
      status: 'Completed',
      description: description || 'Administrative Debit Adjustment',
      reference: `ADMIN-DR-${Math.floor(100000 + Math.random() * 900000)}`,
      receiptId: `REC-${Math.floor(10000 + Math.random() * 90000)}-TX`,
      createdAt: new Date().toISOString()
    };

    // Alert notif
    const alert: Notification = {
      id: `notif-${Date.now()}`,
      customerId: customer.id,
      title: 'Administrative Account Debit',
      message: `Your account was debited with $${debAmt.toLocaleString(undefined, { minimumFractionDigits: 2 })} by bank administration. Ref: ${tx.reference}.`,
      type: 'alert',
      isRead: false,
      createdAt: new Date().toISOString()
    };

    db.transactions.unshift(tx);
    db.notifications.unshift(alert);

    Database.save(db);
    return res.json({ message: 'Account debited successfully', customer: db.customers[idx] });
  });

  // Admin Chats overview (get list of customers who have initiated chat)
  app.get('/api/admin/chats', authMiddleware('admin'), (req, res) => {
    const db = Database.load();

    // Map each customer with their last message and unread count
    const chatUsers = db.customers.map(customer => {
      const msgs = db.chatMessages.filter(m => m.customerId === customer.id);
      if (msgs.length === 0) return null;

      const unreadCount = msgs.filter(m => m.senderRole === 'customer' && !m.isRead).length;
      const lastMsg = msgs[msgs.length - 1];

      return {
        customer: {
          id: customer.id,
          firstName: customer.firstName,
          lastName: customer.lastName,
          email: customer.email,
          profilePic: customer.profilePic,
          username: customer.username
        },
        unreadCount,
        lastMessage: lastMsg
      };
    }).filter(item => item !== null);

    return res.json(chatUsers);
  });

  // Admin Chats: view history of specific customer, and mark them as read
  app.get('/api/admin/chats/:customerId', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    const customerId = req.params.customerId;

    const customer = db.customers.find(c => c.id === customerId);
    if (!customer) return res.status(404).json({ error: 'Customer not found' });

    // Mark customer's messages to admin as read
    db.chatMessages.forEach((m, idx) => {
      if (m.customerId === customerId && m.senderRole === 'customer') {
        db.chatMessages[idx].isRead = true;
      }
    });

    Database.save(db);

    const history = db.chatMessages.filter(m => m.customerId === customerId);
    return res.json({ customer, messages: history });
  });

  // Admin Chats: Send/Reply to a customer
  app.post('/api/admin/chats/:customerId', authMiddleware('admin'), (req, res) => {
    const { message } = req.body;
    const customerId = req.params.customerId;

    if (!message || message.trim() === '') {
      return res.status(400).json({ error: 'Message cannot be empty' });
    }

    const db = Database.load();

    const reply: ChatMessage = {
      id: `chat-${Date.now()}`,
      customerId,
      senderRole: 'admin',
      message: message.trim(),
      isRead: false,
      createdAt: new Date().toISOString()
    };

    db.chatMessages.push(reply);
    Database.save(db);

    return res.json(reply);
  });

  // Admin announcements: create announcement (notification for everyone)
  app.post('/api/admin/announcements', authMiddleware('admin'), (req, res) => {
    const { title, message } = req.body;

    if (!title || !message) {
      return res.status(400).json({ error: 'Announcement title and message are required' });
    }

    const db = Database.load();

    const notif: Notification = {
      id: `notif-${Date.now()}`,
      customerId: 'all',
      title,
      message,
      type: 'announcement',
      isRead: false,
      createdAt: new Date().toISOString()
    };

    db.notifications.unshift(notif);
    Database.save(db);

    return res.json({ message: 'Announcement broadcasted successfully', announcement: notif });
  });

  // Admin Settings: get settings
  app.get('/api/admin/settings', (req, res) => {
    const db = Database.load();
    return res.json(db.settings);
  });

  // Admin Settings: update settings
  app.put('/api/admin/settings', authMiddleware('admin'), (req, res) => {
    const { bankName, primaryColor, logoUrl, enableEmailAlerts, termsContent, privacyContent } = req.body;

    const db = Database.load();
    db.settings.bankName = bankName || db.settings.bankName;
    db.settings.primaryColor = primaryColor || db.settings.primaryColor;
    db.settings.logoUrl = logoUrl || db.settings.logoUrl;
    db.settings.enableEmailAlerts = enableEmailAlerts !== undefined ? enableEmailAlerts : db.settings.enableEmailAlerts;
    db.settings.termsContent = termsContent || db.settings.termsContent;
    db.settings.privacyContent = privacyContent || db.settings.privacyContent;

    Database.save(db);
    return res.json({ message: 'Website settings updated successfully', settings: db.settings });
  });

  // Database Backup: returns full database snapshot
  app.get('/api/admin/backup', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    res.setHeader('Content-disposition', 'attachment; filename=gtb_db_backup.json');
    res.setHeader('Content-type', 'application/json');
    return res.send(JSON.stringify(db, null, 2));
  });

  // Database Restore: restores database snapshot
  app.post('/api/admin/restore', authMiddleware('admin'), (req, res) => {
    const backupData = req.body;

    if (!backupData || !backupData.admins || !backupData.customers) {
      return res.status(400).json({ error: 'Invalid backup dataset. Must contain admin and customer nodes.' });
    }

    Database.save(backupData);
    return res.json({ message: 'Database was successfully restored from backup snapshot.' });
  });


  // ==========================================
  // ADMIN EXTENSIONS: LOANS, CARDS, MULTI-OTP VERIFICATIONS, AUDIT LOGS
  // ==========================================

  // Get all loan applications
  app.get('/api/admin/loans', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    return res.json(db.loans || []);
  });

  // Process loan status (Approve or Reject)
  app.post('/api/admin/loans/:id/status', authMiddleware('admin'), (req, res) => {
    const { status } = req.body; // 'Approved' | 'Rejected'
    if (!status || (status !== 'Approved' && status !== 'Rejected')) {
      return res.status(400).json({ error: 'Invalid status specification' });
    }

    const db = Database.load();
    const loanIdx = (db.loans || []).findIndex(l => l.id === req.params.id);
    if (loanIdx === -1) return res.status(404).json({ error: 'Loan application not found' });

    const loan = db.loans[loanIdx];
    if (loan.status !== 'Pending') {
      return res.status(400).json({ error: 'Loan has already been processed' });
    }

    db.loans[loanIdx].status = status;

    // Notify customer
    db.notifications.unshift({
      id: `notif-${Date.now()}`,
      customerId: loan.customerId,
      title: status === 'Approved' ? 'Loan Application Approved' : 'Loan Application Rejected',
      message: status === 'Approved'
        ? `Congratulations! Your application for a $${loan.amount.toLocaleString()} ${loan.type} Loan has been APPROVED. Funds have been credited to your account.`
        : `Your application for a $${loan.amount.toLocaleString()} ${loan.type} Loan was rejected after standard credit evaluation.`,
      type: status === 'Approved' ? 'success' : 'alert',
      isRead: false,
      createdAt: new Date().toISOString()
    });

    // If approved, update customer balance and add transaction
    if (status === 'Approved') {
      const customerIdx = db.customers.findIndex(c => c.id === loan.customerId);
      if (customerIdx !== -1) {
        db.customers[customerIdx].balance += loan.amount;
        db.customers[customerIdx].availableBalance += loan.amount;

        const tx: Transaction = {
          id: `tx-${Date.now()}-loan`,
          customerId: loan.customerId,
          customerName: loan.customerName,
          type: 'Deposit',
          amount: loan.amount,
          status: 'Completed',
          description: `Credit: Approved ${loan.type} Loan Funds`,
          reference: `LOAN-CR-${Math.floor(100000 + Math.random() * 900000)}`,
          receiptId: `REC-${Math.floor(10000 + Math.random() * 90000)}-TX`,
          createdAt: new Date().toISOString()
        };
        db.transactions.unshift(tx);
      }
    }

    logAudit('admin-id', 'admin', 'admin', `Loan ${status}`, `${status} $${loan.amount} loan request for client ${loan.customerName}`);
    Database.save(db);

    return res.json({ message: `Loan successfully ${status.toLowerCase()}`, loan: db.loans[loanIdx] });
  });

  // Get all card requests
  app.get('/api/admin/cards', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    return res.json(db.cardRequests || []);
  });

  // Process ATM Card requests
  app.post('/api/admin/cards/:id/status', authMiddleware('admin'), (req, res) => {
    const { status } = req.body; // 'Approved' | 'Shipped' | 'Delivered' | 'Rejected'
    if (!status) {
      return res.status(400).json({ error: 'Please provide request status' });
    }

    const db = Database.load();
    const cardIdx = (db.cardRequests || []).findIndex(c => c.id === req.params.id);
    if (cardIdx === -1) return res.status(404).json({ error: 'Card request not found' });

    const request = db.cardRequests[cardIdx];
    db.cardRequests[cardIdx].status = status;

    // If approved, generate virtual card details
    if (status === 'Approved' && !request.cardNumber) {
      const generateNum = () => {
        let num = "4111";
        for (let i = 0; i < 3; i++) {
          num += " " + Math.floor(1000 + Math.random() * 9000);
        }
        return num;
      };
      db.cardRequests[cardIdx].cardNumber = generateNum();
      const month = String(new Date().getMonth() + 1).padStart(2, '0');
      const year = String(new Date().getFullYear() + 5).slice(-2);
      db.cardRequests[cardIdx].expiryDate = `${month}/${year}`;
      db.cardRequests[cardIdx].cvv = String(Math.floor(100 + Math.random() * 900));
    }

    // Notify customer
    db.notifications.unshift({
      id: `notif-${Date.now()}`,
      customerId: request.customerId,
      title: `ATM Card Update: ${status}`,
      message: `Your request for a ${request.type} card has been updated to ${status}.` + (status === 'Approved' ? ' Your virtual card details are now active in your portal.' : ''),
      type: status === 'Rejected' ? 'alert' : 'success',
      isRead: false,
      createdAt: new Date().toISOString()
    });

    logAudit('admin-id', 'admin', 'admin', `Card Request ${status}`, `Set card request ${req.params.id} to ${status}`);
    Database.save(db);

    return res.json({ message: `Card request set to ${status}`, request: db.cardRequests[cardIdx] });
  });

  // Get all transfer verifications
  app.get('/api/admin/transfer-verifications', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    return res.json(db.transferVerifications || []);
  });

  // Regenerate OTP for transfer verification and unlock if locked
  app.post('/api/admin/transfer-verifications/:id/regenerate', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    const vIndex = (db.transferVerifications || []).findIndex(v => v.id === req.params.id);
    if (vIndex === -1) return res.status(404).json({ error: 'Transfer request not found' });

    const newOtp = generateOTP();
    db.transferVerifications[vIndex].otpCode = newOtp;
    db.transferVerifications[vIndex].otpAttempts = 0;
    db.transferVerifications[vIndex].status = 'Pending'; // unlock
    db.transferVerifications[vIndex].otpExpiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString();

    logAudit('admin-id', 'admin', 'admin', 'Regenerate OTP', `Regenerated OTP for transfer verification ${req.params.id}`);
    Database.save(db);

    return res.json({ message: 'OTP regenerated successfully and transfer unlocked!', verification: db.transferVerifications[vIndex] });
  });

  // Reject transfer verification
  app.post('/api/admin/transfer-verifications/:id/reject', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    const vIndex = (db.transferVerifications || []).findIndex(v => v.id === req.params.id);
    if (vIndex === -1) return res.status(404).json({ error: 'Transfer request not found' });

    const verification = db.transferVerifications[vIndex];
    db.transferVerifications[vIndex].status = 'Rejected';

    // Notify customer
    db.notifications.unshift({
      id: `notif-${Date.now()}`,
      customerId: verification.customerId,
      title: 'Transfer Request Rejected',
      message: `Your pending transfer of $${verification.amount.toLocaleString()} to ${verification.beneficiaryName} has been rejected by administration.`,
      type: 'alert',
      isRead: false,
      createdAt: new Date().toISOString()
    });

    logAudit('admin-id', 'admin', 'admin', 'Reject Transfer', `Rejected pending transfer ${req.params.id} for client ${verification.customerName}`);
    Database.save(db);

    return res.json({ message: 'Transfer request rejected successfully.', verification: db.transferVerifications[vIndex] });
  });

  // Get all audit logs
  app.get('/api/admin/audit-logs', authMiddleware('admin'), (req, res) => {
    const db = Database.load();
    return res.json(db.auditLogs || []);
  });


  // ==========================================
  // VITE & STATIC FILES SERVING (SPA FALLBACK)
  // ==========================================

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[Global Trust Bank] Full Stack server running at http://localhost:${PORT}`);
  });
}

startServer().catch(err => {
  console.error('Server failed to start:', err);
});
