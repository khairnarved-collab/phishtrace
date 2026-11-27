// Demo inputs for the "Try a sample" buttons. These are invented examples.

export const SAMPLE_URLS = [
  { label: "Official site (google.com)", value: "https://www.google.com" },
  { label: "Fake PayPal login", value: "http://paypal-secure-login.verify-account.xyz/webscr?cmd=login" },
  { label: "IP address link", value: "http://192.168.1.5/login.php" },
  { label: "Look-alike domain", value: "https://paypa1.com/signin" },
  { label: "'@' trick", value: "https://www.apple.com@secure-update.top/verify" },
  { label: "Hidden redirect", value: "https://example.com/redirect?url=https://evil.example/login&session=8f3a" },
];

export const SAMPLE_WEBSITES = [
  { label: "example.com", value: "https://example.com" },
  { label: "GitHub login (official)", value: "https://github.com/login" },
  { label: "Blocked: localhost", value: "http://127.0.0.1:8000" },
  { label: "Blocked: cloud metadata", value: "http://169.254.169.254/latest/meta-data/" },
  { label: "Unreachable site", value: "https://this-domain-does-not-exist-12345.com" },
];

export const SAMPLE_EMAILS = [
  {
    label: "Fake PayPal suspension",
    content: `From: PayPal Security <service.alert29481@gmail.com>
Reply-To: billing-dept@secure-verify-team.top
Subject: URGENT: Your PayPal account has been suspended

Dear Customer,

We detected unusual activity on your account. Your account has been suspended
until you verify your identity. You must act now - failure to verify within 24 hours
will result in your account being permanently closed.

Click here to confirm your password and billing information:
http://paypal.com.secure-login.verify-account.xyz/webscr?cmd=_login&redirect=http://evil.example

Please also have your credit card number and CVV ready.

Thank you,
PayPal Security Team`,
  },
  {
    label: "Lottery / prize scam",
    content: `From: "Amazon Rewards" <rewards@amaz0n-prizes.click>
Subject: CONGRATULATIONS!!! You have WON a FREE iPhone!

Dear Winner,

CONGRATULATIONS!!! You have been selected as our lucky winner of a FREE iPhone 16 and
a cash reward of 5 lakh rupees! To claim your prize, kindly pay a small processing fee
using gift cards or Bitcoin and send your bank account details and Aadhaar number.

Claim now: https://bit.ly/claim-prize-now

This offer expires today only!`,
  },
  {
    label: "Normal work email",
    content: `From: Priya Sharma <priya.sharma@example.org>
Subject: Notes from Tuesday's project meeting

Hi Rahul,

Thanks for joining the meeting on Tuesday. The notes are in our shared folder as usual.
The next meeting is on 4 December at 3 pm.

Let me know if I missed anything.

Best regards,
Priya`,
  },
];
