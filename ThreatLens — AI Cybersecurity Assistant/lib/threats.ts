// ThreatLens knowledge base: every threat type the engine can recognise, the
// signals that point to it, and the steps that solve it. The rule engine
// (lib/engine.ts) scores descriptions against these signals, and the AI layer
// (lib/ai.ts) is constrained to the same ids so both can be blended.

export type Severity = "Low" | "Medium" | "High" | "Critical";

export interface Signal {
  re: RegExp;
  w: number; // weight 1 (weak hint) … 5 (near-certain marker)
  label: string;
}

export interface SolveStep {
  title: string;
  detail: string;
}

export interface FollowUp {
  id: string;
  question: string;
  yes: Record<string, number>; // threatId -> weight added when answered "yes"
  no?: Record<string, number>; // threatId -> weight added (usually negative) when "no"
  compromise?: boolean; // a "yes" means the user is already compromised
}

export interface ThreatType {
  id: string;
  name: string;
  family: string;
  severity: Severity;
  summary: string;
  signals: Signal[];
  immediate: string[];
  solve: SolveStep[];
  prevention: string[];
  followUps: FollowUp[];
}

const r = (s: string) => new RegExp(s, "i");

export const THREATS: ThreatType[] = [
  {
    id: "credential-phishing",
    name: "Credential / OTP Phishing",
    family: "Social engineering",
    severity: "High",
    summary:
      "A fake message or page imitates a trusted brand to trick you into typing a password, OTP or PIN that the attacker then reuses.",
    signals: [
      { re: r("\\b(otp|one[- ]time (pass(word|code)|code)|verification code|2fa code)\\b"), w: 3, label: "Mentions an OTP / verification code" },
      { re: r("\\b(verify|confirm|validate|re-?activate) (your )?(account|identity|details|login)"), w: 4, label: "Asks to verify or confirm an account" },
      { re: r("\\b(account|card|wallet).{0,25}(suspend|block|locked|deactivat|clos|expir)"), w: 4, label: "Threatens account suspension or blocking" },
      { re: r("\\b(log ?in|sign ?in|password|credentials?)\\b"), w: 2, label: "Involves login credentials" },
      { re: r("\\b(link|click|url|website|page)\\b"), w: 1, label: "Contains or references a link" },
      { re: r("\\b(urgent|immediately|within 24 ?h|today only|final (notice|warning)|act now)\\b"), w: 2, label: "Uses urgency pressure" },
      { re: r("\\b(fake|spoof|look-?alike|similar looking|not the real) (site|page|website|domain|email)"), w: 4, label: "Lookalike / fake page described" },
      { re: r("\\b(email|sms|text message|whatsapp|message)\\b.{0,40}\\b(bank|paypal|amazon|microsoft|apple|netflix|google|courier|delivery)"), w: 2, label: "Message impersonating a known brand" },
      { re: r("\\bphish"), w: 5, label: "Explicitly described as phishing" },
    ],
    immediate: [
      "Do not click the link, reply, or share any OTP, PIN or password.",
      "Close the page and open the official app or type the official website address yourself.",
      "If you already typed a password, change it right now from a trusted device.",
    ],
    solve: [
      { title: "Stop the exposure", detail: "Close the message or tab. Do not reply, call back, or use any contact details from the message." },
      { title: "Change the exposed password", detail: "From a clean device, change the password on the real site, plus every other site where you reused it. Use a unique passphrase or a password manager." },
      { title: "Turn on app-based MFA", detail: "Enable an authenticator app or passkey (not SMS if you can avoid it) so a stolen password alone is useless." },
      { title: "Kick out the attacker", detail: "Use 'Sign out of all sessions', review recent logins and connected devices, and remove unknown recovery emails, phone numbers and email-forwarding rules." },
      { title: "Report & block", detail: "Report the message as phishing in your email/SMS app, notify the impersonated brand, and report it to your national cybercrime portal (e.g. cybercrime.gov.in, reportfraud.ftc.gov, or Action Fraud)." },
    ],
    prevention: [
      "Never enter credentials from a link in a message — navigate to the site yourself.",
      "Use a password manager: it won't autofill on a lookalike domain.",
      "Legitimate companies never ask for your OTP.",
    ],
    followUps: [
      { id: "entered-password", question: "Did you type your password or PIN on the page?", yes: { "credential-phishing": 4, "account-takeover": 3 }, no: { "account-takeover": -2 }, compromise: true },
      { id: "shared-otp", question: "Did you share an OTP or verification code with anyone?", yes: { "credential-phishing": 4, "financial-fraud": 3, "account-takeover": 3 }, compromise: true },
    ],
  },
  {
    id: "financial-fraud",
    name: "Payment / UPI / Bank Fraud",
    family: "Financial crime",
    severity: "Critical",
    summary:
      "Money is moved or requested through deception — fake collect requests, QR codes that debit instead of credit, card misuse or fraudulent transfers.",
    signals: [
      { re: r("\\b(upi|gpay|google pay|phonepe|paytm|bhim|venmo|zelle|cash ?app)\\b"), w: 3, label: "Involves a payment app / UPI" },
      { re: r("(\\b(money|amount|rs\\.?|inr|usd|funds?)\\b|₹|\\$).{0,30}\\b(deduct|debit|withdraw|transferr?|stolen|gone|missing|taken)"), w: 5, label: "Money was deducted or transferred" },
      { re: r("\\b(unauthori[sz]ed|unknown|fraudulent|suspicious) (transaction|payment|charge|debit|purchase)"), w: 5, label: "Unauthorized transaction reported" },
      { re: r("\\b(collect request|payment request|scan (the|this)? ?qr|qr code)\\b"), w: 4, label: "QR / collect-request trick" },
      { re: r("\\b(refund|cashback|reversal)\\b"), w: 2, label: "Fake refund / cashback lure" },
      { re: r("\\b(bank|credit card|debit card|card number|cvv|atm)\\b"), w: 2, label: "Bank or card details involved" },
      { re: r("\\b(enter (your )?(upi )?pin|upi pin)\\b"), w: 4, label: "Asked to enter a UPI PIN" },
      { re: r("\\b(paid|sent money|transferred)\\b"), w: 3, label: "User already paid / transferred" },
    ],
    immediate: [
      "Call your bank's 24×7 fraud helpline now and block the card / UPI ID.",
      "Never enter a UPI PIN to receive money — PINs are only for sending.",
      "Report within 24 hours (India: call 1930 / cybercrime.gov.in) — fast reports can freeze the money.",
    ],
    solve: [
      { title: "Freeze the money trail", detail: "Call your bank's fraud line and the national helpline (India 1930). Ask them to block the card/UPI and raise a chargeback or dispute for each transaction." },
      { title: "Block payment instruments", detail: "Block or hot-list cards in your banking app, disable UPI/International/online transactions temporarily, and change your UPI PIN and net-banking password." },
      { title: "File an official complaint", detail: "Register a complaint on the cybercrime portal with transaction IDs, screenshots, the attacker's phone/UPI ID, and keep the acknowledgement number for the bank." },
      { title: "Secure linked accounts", detail: "Change email and phone-carrier passwords tied to the bank, and check for new payees, mandates or auto-debits you didn't create." },
      { title: "Monitor for 30 days", detail: "Watch statements and credit reports; set transaction alerts for every debit, and consider a credit freeze if identity details were shared." },
    ],
    prevention: [
      "You never need a PIN or OTP to receive money.",
      "Verify payment requests by calling the person on a number you already know.",
      "Set low daily transaction limits on UPI and cards.",
    ],
    followUps: [
      { id: "money-lost", question: "Has money already left your account?", yes: { "financial-fraud": 5 }, no: { "financial-fraud": -1 }, compromise: true },
    ],
  },
  {
    id: "account-takeover",
    name: "Account Takeover / Unauthorized Login",
    family: "Account compromise",
    severity: "High",
    summary:
      "Someone else has (or is trying to get) control of one of your accounts — email, social media, cloud or banking.",
    signals: [
      { re: r("\\b(hacked|compromised|taken over|someone (else )?(logged|signed) in|lost access)\\b"), w: 5, label: "Account described as hacked / lost access" },
      { re: r("\\b(new|unknown|unrecogni[sz]ed|suspicious) (login|sign-?in|device|location|session)"), w: 4, label: "Unrecognised login or device" },
      { re: r("\\b(password (was )?changed|can'?t log ?in|cannot log ?in|locked out|recovery email changed)\\b"), w: 4, label: "Password/recovery details changed" },
      { re: r("\\b(posts?|messages?|emails?) (i )?(didn'?t|did not) (send|make|write)"), w: 4, label: "Activity you didn't perform" },
      { re: r("\\b(instagram|facebook|whatsapp|gmail|outlook|twitter|x account|telegram|snapchat|discord|steam)\\b"), w: 1, label: "Involves an online account" },
      { re: r("\\b(login alert|security alert|2fa (was )?disabled)\\b"), w: 3, label: "Security alerts received" },
    ],
    immediate: [
      "Use the platform's official 'hacked account' recovery flow immediately.",
      "Change the password and sign out of all other sessions.",
      "Warn your contacts not to trust messages sent from the account.",
    ],
    solve: [
      { title: "Regain control", detail: "Use the official recovery page (e.g. accounts.google.com/signin/recovery, facebook.com/hacked, instagram.com/hacked). Prove identity with your old password, recovery phone or ID." },
      { title: "Reset & lock down", detail: "Set a new unique password, enable authenticator-app MFA or passkeys, and save backup codes offline." },
      { title: "Evict the intruder", detail: "Sign out all sessions, remove unknown devices, connected apps, recovery emails/phones, and email forwarding or filter rules the attacker added." },
      { title: "Secure the email first", detail: "Your email resets every other account — secure it first, then change passwords on accounts that share the same password." },
      { title: "Damage control", detail: "Tell contacts about any fake messages, delete scam posts, and check for purchases or data exports made while the account was hijacked." },
    ],
    prevention: [
      "Unique passwords everywhere + a password manager.",
      "Passkeys or authenticator-app MFA on email, banking and social.",
      "Review connected apps every few months.",
    ],
    followUps: [
      { id: "locked-out", question: "Are you currently locked out of the account?", yes: { "account-takeover": 4 }, compromise: true },
    ],
  },
  {
    id: "malware",
    name: "Malware / Trojan Infection",
    family: "Malicious software",
    severity: "High",
    summary:
      "A malicious file or app may have been run on your device, potentially stealing data, passwords or giving remote control.",
    signals: [
      { re: r("\\b(virus|malware|trojan|worm|infected|keylogger|stealer|rootkit|botnet)\\b"), w: 5, label: "Malware explicitly mentioned" },
      { re: r("\\.(exe|apk|msi|scr|bat|js|vbs|jar|dmg|iso|lnk)\\b|\\b(exe|apk) file"), w: 4, label: "Executable / installer file involved" },
      { re: r("\\b(download(ed)?|attachment|installed|opened (the|a) file|zip file|macro|enable (content|editing))\\b"), w: 3, label: "Downloaded or opened a file" },
      { re: r("\\b(slow|lag(gy)?|overheat|battery drain|fan (is )?loud|high cpu|crash(es|ing)?)\\b"), w: 2, label: "Device performance problems" },
      { re: r("\\b(antivirus|defender|av) (disabled|turned off|detected|alert|warning)"), w: 4, label: "Antivirus alert or disabled" },
      { re: r("\\b(strange|unknown|new) (app|program|process|icon|software)\\b"), w: 3, label: "Unknown app or process appeared" },
      { re: r("\\b(pirated|crack(ed)?|keygen|mod apk|free (download|software))\\b"), w: 3, label: "Pirated / cracked software" },
    ],
    immediate: [
      "Disconnect the device from Wi-Fi/Ethernet if it behaves strangely.",
      "Do not log into banking or email from this device until it is cleaned.",
      "Do not run the file again — leave it for the antivirus to quarantine.",
    ],
    solve: [
      { title: "Isolate the device", detail: "Disconnect from the network to stop data theft and spreading. Keep it powered on if you plan to involve an IT team (preserves evidence)." },
      { title: "Scan and remove", detail: "Run a full offline scan (Windows Defender Offline, Malwarebytes, or your mobile OS's Play Protect). On phones, uninstall unknown apps and revoke Device-Admin / Accessibility permissions first." },
      { title: "Rotate credentials from a clean device", detail: "Assume saved passwords and browser cookies were stolen. Change email, banking and work passwords from another device and sign out all sessions." },
      { title: "Remove persistence", detail: "Check startup programs, scheduled tasks, browser extensions and unknown profiles. If the infection persists, back up personal files and reinstall the OS." },
      { title: "Patch and harden", detail: "Install OS/browser updates, keep the antivirus on, and only install software from official stores." },
    ],
    prevention: [
      "Install apps only from official stores and vendors.",
      "Never enable macros in documents from email.",
      "Keep automatic updates on.",
    ],
    followUps: [
      { id: "ran-file", question: "Did you open, install or run the downloaded file?", yes: { malware: 5, ransomware: 1, "spyware-stalkerware": 1 }, no: { malware: -3 }, compromise: true },
    ],
  },
  {
    id: "ransomware",
    name: "Ransomware",
    family: "Malicious software",
    severity: "Critical",
    summary: "Files are encrypted or locked and a payment is demanded to restore them, often with a threat to leak data.",
    signals: [
      { re: r("\\bransom"), w: 5, label: "Ransom mentioned" },
      { re: r("\\b(files?|documents?|photos?) (are |were |got )?(encrypted|locked|renamed|unreadable|won'?t open)"), w: 5, label: "Files encrypted or unreadable" },
      { re: r("\\b(strange|new|weird) (file )?extension"), w: 4, label: "Files have strange new extensions" },
      { re: r("\\b(pay|send) (in )?(bitcoin|btc|crypto|monero)\\b|\\bbitcoin\\b"), w: 3, label: "Crypto payment demanded" },
      { re: r("\\b(decrypt|decryption key|readme\\.txt|how_to_recover)\\b"), w: 4, label: "Decryption note found" },
    ],
    immediate: [
      "Disconnect the device and any shared drives from the network immediately.",
      "Do not pay — payment doesn't guarantee recovery and funds more attacks.",
      "Photograph the ransom note; don't delete encrypted files.",
    ],
    solve: [
      { title: "Contain the spread", detail: "Unplug network cables, turn off Wi-Fi, disconnect USB/backup drives and cloud-sync clients so they aren't encrypted too." },
      { title: "Identify the strain", detail: "Upload the ransom note or an encrypted sample to ID Ransomware (id-ransomware.malwarehunterteam.com), then check nomoreransom.org for a free decryptor." },
      { title: "Report it", detail: "Report to your national cybercrime authority and, for businesses, your incident-response provider/insurer. Preserve logs and the note as evidence." },
      { title: "Restore from clean backups", detail: "Wipe and reinstall the affected device, then restore files from offline or versioned cloud backups made before the infection." },
      { title: "Close the entry point", detail: "Change all passwords, patch the OS, disable exposed RDP, and enable MFA on remote access to stop re-infection." },
    ],
    prevention: [
      "Keep a 3-2-1 backup (one copy offline).",
      "Patch quickly; never expose RDP to the internet.",
      "Use versioned cloud storage for important files.",
    ],
    followUps: [
      { id: "files-encrypted", question: "Are your files currently unreadable or renamed with a new extension?", yes: { ransomware: 6 }, no: { ransomware: -4 }, compromise: true },
    ],
  },
  {
    id: "tech-support-scam",
    name: "Tech-Support / Scareware Scam",
    family: "Social engineering",
    severity: "High",
    summary:
      "A fake alert or caller claims your device is infected and pushes you to call a number, install remote-access software or pay for a 'fix'.",
    signals: [
      { re: r("\\b(pop-?up|alert|warning).{0,40}\\b(virus|infected|hacked|call|microsoft|apple|windows)"), w: 5, label: "Scary virus pop-up" },
      { re: r("\\b(call|phone|toll[- ]free) (this |the )?(number|support|helpline)"), w: 3, label: "Told to call a support number" },
      { re: r("\\b(anydesk|teamviewer|quick ?support|ultraviewer|rustdesk|remote (access|desktop|control))\\b"), w: 5, label: "Remote-access tool requested" },
      { re: r("\\b(microsoft|apple|windows|amazon) (support|technician|security team)\\b"), w: 4, label: "Claims to be official tech support" },
      { re: r("\\b(browser (is )?(locked|frozen)|can'?t close (the )?(page|tab|browser)|full ?screen)\\b"), w: 4, label: "Browser locked / full-screen page" },
      { re: r("\\b(gift cards?|google play cards?|itunes cards?)\\b"), w: 4, label: "Asked to pay with gift cards" },
    ],
    immediate: [
      "Don't call the number or install anything they ask for.",
      "Force-close the browser (Ctrl+Shift+Esc / Force Quit) — the pop-up is just a web page.",
      "If you gave remote access, disconnect from the internet now.",
    ],
    solve: [
      { title: "Escape the fake alert", detail: "Close the browser via Task Manager / Force Quit. On reopen, don't restore the previous session. Clear browser site data for the scam page." },
      { title: "Remove remote access", detail: "Uninstall AnyDesk, TeamViewer, etc. if a stranger used them, and check for new user accounts or unknown programs they installed." },
      { title: "Scan the device", detail: "Run a full antivirus scan — scammers often leave behind remote tools or password stealers." },
      { title: "Protect money and passwords", detail: "If you paid or logged into banking during the session, call your bank, dispute the charge, and change passwords from another device." },
      { title: "Report", detail: "Report the number and site to your cybercrime portal and the impersonated company (e.g. microsoft.com/reportascam)." },
    ],
    prevention: [
      "Real companies never show pop-ups with phone numbers.",
      "Never give remote access to an unsolicited caller.",
      "Use a reputable ad/script blocker.",
    ],
    followUps: [
      { id: "remote-access", question: "Did you install a remote-access app or let someone control your screen?", yes: { "tech-support-scam": 5, "spyware-stalkerware": 3, malware: 2 }, compromise: true },
    ],
  },
  {
    id: "sim-swap",
    name: "SIM Swap / Phone Number Hijack",
    family: "Account compromise",
    severity: "Critical",
    summary:
      "An attacker moves your phone number to their SIM to receive your OTPs and reset your bank and email accounts.",
    signals: [
      { re: r("\\b(sim|esim)\\b.{0,30}\\b(swap|stopped|deactivat|not working|no (signal|service)|blocked|replace|ported)"), w: 5, label: "SIM suddenly stopped working / swapped" },
      { re: r("\\b(no (network|signal|service)|sos only|emergency calls only)\\b"), w: 3, label: "Phone lost network unexpectedly" },
      { re: r("\\b(carrier|telecom|jio|airtel|vodafone|vi|verizon|at&t|t-mobile)\\b"), w: 1, label: "Mobile carrier involved" },
      { re: r("\\b(port(ing)?|upgrade (to )?(4g|5g|esim)|sim upgrade)\\b"), w: 3, label: "SIM upgrade / porting request" },
      { re: r("\\b(otp|code)s? (are )?not (coming|arriving|received)"), w: 3, label: "Not receiving OTPs" },
    ],
    immediate: [
      "Call your carrier from another phone and ask them to block the SIM and freeze porting.",
      "Call your bank to freeze accounts that use your number for OTPs.",
      "Change email passwords from a clean device.",
    ],
    solve: [
      { title: "Reclaim your number", detail: "Contact your carrier from another phone or visit a store with ID. Ask them to reverse the swap and add a port-out PIN / SIM lock." },
      { title: "Freeze financial access", detail: "Ask banks and payment apps to block transactions and OTP delivery to the number until you confirm control." },
      { title: "Secure email & accounts", detail: "Change email passwords, remove the phone as the only recovery option, and switch MFA from SMS to an authenticator app or passkey." },
      { title: "Check for damage", detail: "Review bank statements, crypto wallets and account recovery emails for changes made during the hijack." },
      { title: "Report", detail: "File a police/cybercrime complaint — carriers and banks often need the reference number." },
    ],
    prevention: [
      "Add a carrier account PIN / port-out protection.",
      "Use authenticator apps instead of SMS where possible.",
      "Don't publish your phone number publicly.",
    ],
    followUps: [
      { id: "sim-dead", question: "Did your phone suddenly lose all signal while others nearby had service?", yes: { "sim-swap": 5 }, no: { "sim-swap": -3 }, compromise: true },
    ],
  },
  {
    id: "identity-theft",
    name: "Identity Theft / KYC Fraud",
    family: "Financial crime",
    severity: "High",
    summary:
      "Personal identity documents or numbers are used (or requested) to open accounts, take loans or impersonate you.",
    signals: [
      { re: r("\\b(kyc|aadhaar|aadhar|pan card|ssn|social security|passport|driver'?s licen[cs]e|national id)\\b"), w: 4, label: "Identity documents involved" },
      { re: r("\\b(loan|credit card|account) (i )?(didn'?t|did not|never) (apply|open|take)"), w: 5, label: "Accounts or loans you never opened" },
      { re: r("\\b(selfie|photo of (my )?id|id photo|upload (my )?documents?)\\b"), w: 3, label: "Asked to upload ID / selfie" },
      { re: r("\\b(kyc (update|expired|pending)|update (your )?kyc)\\b"), w: 4, label: "Fake KYC update request" },
      { re: r("\\b(credit (report|score)|collection agency|debt collector)\\b"), w: 3, label: "Unexpected credit activity" },
    ],
    immediate: [
      "Don't send ID photos, selfies or document numbers to unverified contacts.",
      "Check your credit report for accounts you don't recognise.",
      "Lock biometric/ID usage where your country allows it (e.g. Aadhaar biometric lock).",
    ],
    solve: [
      { title: "Freeze your credit", detail: "Place a credit freeze or fraud alert with the credit bureaus so new loans/cards can't be opened in your name." },
      { title: "Lock ID services", detail: "Lock biometrics (e.g. via the mAadhaar app), and request reissue of compromised documents where possible." },
      { title: "Dispute fraudulent accounts", detail: "Contact each lender for accounts you didn't open, file a dispute with the bureau, and request written closure." },
      { title: "File reports", detail: "File a police/cybercrime report (and identitytheft.gov in the US). Lenders need this for disputes." },
      { title: "Monitor", detail: "Check your credit report monthly for 6–12 months and set up alerts." },
    ],
    prevention: [
      "Banks never ask for KYC through SMS links or WhatsApp.",
      "Watermark ID copies with purpose and date.",
      "Shred documents with personal details.",
    ],
    followUps: [
      { id: "sent-id", question: "Did you send ID documents, selfies or ID numbers to anyone?", yes: { "identity-theft": 5 }, compromise: true },
    ],
  },
  {
    id: "sextortion",
    name: "Sextortion / Blackmail",
    family: "Extortion",
    severity: "High",
    summary:
      "Someone threatens to publish intimate images, videos or 'recorded webcam footage' unless you pay — often a bluff using a leaked password as 'proof'.",
    signals: [
      { re: r("\\b(blackmail|extort|threaten(ing)? to (leak|share|post|send))"), w: 5, label: "Blackmail / extortion threat" },
      { re: r("\\b(nude|intimate|private) (photos?|images?|videos?|pictures?)\\b"), w: 4, label: "Intimate images mentioned" },
      { re: r("\\b(webcam|camera) (recorded|footage|hacked)|recorded you\\b"), w: 4, label: "Claims you were recorded on webcam" },
      { re: r("\\b(video call|sextortion)\\b"), w: 3, label: "Video-call trap" },
      { re: r("\\b(my (old )?password (was )?in the (email|subject))"), w: 4, label: "Uses your old password as 'proof'" },
    ],
    immediate: [
      "Do not pay or negotiate — payment almost always leads to more demands.",
      "Stop all contact, but don't delete the messages: screenshot everything.",
      "You are not alone and not at fault — report it.",
    ],
    solve: [
      { title: "Cut contact & preserve evidence", detail: "Stop replying. Screenshot chats, profile URLs, payment demands, and the attacker's usernames before blocking." },
      { title: "Lock down social profiles", detail: "Make profiles and friend lists private so the attacker can't find people to send content to." },
      { title: "Remove the content", detail: "Use StopNCII.org (adults) or Take It Down (NCMEC, under 18) to hash images so platforms block them, and report the account on each platform." },
      { title: "Report to authorities", detail: "File a cybercrime/police report. For mass 'webcam' emails with an old password, change that password everywhere — the threat is a bluff." },
      { title: "Get support", detail: "Talk to someone you trust or a helpline. Extortion is a crime and victims are not to blame." },
    ],
    prevention: [
      "Be wary of strangers who quickly move to video calls.",
      "Cover webcams when not in use.",
      "Change any password that appears in a breach.",
    ],
    followUps: [],
  },
  {
    id: "spyware-stalkerware",
    name: "Spyware / Stalkerware / Remote Control",
    family: "Surveillance",
    severity: "High",
    summary:
      "Software or a person is secretly monitoring your device — reading messages, tracking location or controlling the screen.",
    signals: [
      { re: r("\\b(spyware|stalkerware|monitoring app|tracking me|being (watched|tracked|monitored))\\b"), w: 5, label: "Feels watched or tracked" },
      { re: r("\\b(mouse|cursor|screen) (is )?(moving|moves|clicking) (by itself|on its own)"), w: 5, label: "Device controlled remotely" },
      { re: r("\\b(knows|knew) (where i|about my|what i)\\b"), w: 4, label: "Someone knows private details" },
      { re: r("\\b(camera|mic(rophone)?) (light|indicator|turns? on)"), w: 4, label: "Camera / mic turning on by itself" },
      { re: r("\\b(partner|ex|boyfriend|girlfriend|husband|wife|spouse) (had|has|took) (access|my phone)"), w: 4, label: "Someone had physical access to the phone" },
      { re: r("\\b(accessibility|device admin) (permission|service)\\b"), w: 3, label: "Suspicious accessibility / admin permissions" },
    ],
    immediate: [
      "If your safety may be at risk, contact a domestic-violence or safety helpline before removing anything (removal can alert the abuser).",
      "Use a different, trusted device for sensitive communication.",
      "Check apps with Accessibility, Device Admin, VPN or Location permissions.",
    ],
    solve: [
      { title: "Plan for safety first", detail: "If someone you know installed it, removing it may alert them. Make a safety plan with a helpline (e.g. stopstalkerware.org resources)." },
      { title: "Find the monitor", detail: "Review Settings → Apps for unknown apps, Accessibility services, Device-Admin apps, VPN profiles, and on iPhone, configuration profiles and 'Safety Check'." },
      { title: "Remove & secure", detail: "Revoke permissions and uninstall suspicious apps, then run a mobile security scan. For persistent cases, back up photos/contacts and factory-reset." },
      { title: "Secure cloud accounts", detail: "Change your Apple ID/Google password, sign out unknown devices, and turn off location/family sharing with the suspected person." },
      { title: "Harden the device", detail: "Set a new device PIN the other person doesn't know, enable automatic updates and lock-screen notifications privacy." },
    ],
    prevention: [
      "Never share your phone PIN.",
      "Review app permissions monthly.",
      "Use iPhone Safety Check / Android Privacy Dashboard.",
    ],
    followUps: [],
  },
  {
    id: "data-breach",
    name: "Data Breach / Leaked Credentials",
    family: "Exposure",
    severity: "Medium",
    summary:
      "Your email, password or personal data appeared in a breach or leak, which attackers use for credential-stuffing and targeted scams.",
    signals: [
      { re: r("\\b(data )?breach(ed)?\\b|\\bleak(ed)?\\b"), w: 4, label: "Breach / leak mentioned" },
      { re: r("\\b(have ?i ?been ?pwned|hibp|dark ?web|pastebin)\\b"), w: 5, label: "Found on breach-check or dark web" },
      { re: r("\\b(password|email) (was |is )?(exposed|found|leaked|compromised)"), w: 4, label: "Password/email exposed" },
      { re: r("\\b(company|service|website) (got|was) hacked\\b"), w: 3, label: "A service you use was hacked" },
      { re: r("\\b(same|reuse[d]?) password"), w: 2, label: "Password reuse" },
    ],
    immediate: [
      "Change the leaked password on that site and everywhere you reused it.",
      "Enable MFA on the affected account.",
      "Expect targeted phishing that uses the leaked details.",
    ],
    solve: [
      { title: "Check what leaked", detail: "Look your email up on haveibeenpwned.com and read the breach notice to see if passwords, phone numbers or card data were included." },
      { title: "Rotate passwords", detail: "Change the breached password and every reuse. A password manager makes unique passwords easy." },
      { title: "Add MFA", detail: "Turn on authenticator-app MFA or passkeys on email, banking and social accounts." },
      { title: "Protect financial data", detail: "If card data leaked, ask the bank to reissue the card; if ID numbers leaked, consider a credit freeze." },
      { title: "Stay alert", detail: "Treat unexpected emails referencing the breached service as phishing for the next few months." },
    ],
    prevention: ["Unique passwords per site.", "Subscribe to breach notifications.", "Share the minimum data with services."],
    followUps: [],
  },
  {
    id: "investment-scam",
    name: "Investment / Crypto / Job Scam",
    family: "Fraud",
    severity: "High",
    summary:
      "Promises of high returns, easy part-time 'tasks' or crypto trading profits that require you to deposit money first — the platform is fake.",
    signals: [
      { re: r("\\b(invest(ment)?|trading|forex|crypto|bitcoin|usdt|stock tips?)\\b"), w: 2, label: "Investment / crypto offer" },
      { re: r("\\b(guaranteed|double|high|daily) (returns?|profits?|income)\\b"), w: 5, label: "Guaranteed / unrealistic returns" },
      { re: r("\\b(part[- ]time|work from home|task|like (youtube )?videos|rate (hotels|products)|telegram (job|task))\\b"), w: 4, label: "Easy part-time task job" },
      { re: r("\\b(withdraw(al)?|can'?t withdraw|pay (a )?(tax|fee) to withdraw|deposit (more|first))\\b"), w: 5, label: "Withdrawal blocked / pay to withdraw" },
      { re: r("\\b(registration|joining|processing) fee\\b"), w: 4, label: "Upfront fee requested" },
      { re: r("\\b(telegram|whatsapp) (group|channel)\\b"), w: 2, label: "Recruited via Telegram/WhatsApp group" },
    ],
    immediate: [
      "Stop sending money — 'fees to withdraw' never end.",
      "Don't recruit friends or share your ID with the platform.",
      "Save chats, wallet addresses and transaction IDs.",
    ],
    solve: [
      { title: "Stop payments", detail: "Make no further deposits, fees or 'taxes'. The balance shown on the site is fake." },
      { title: "Report quickly", detail: "Report to your bank and cybercrime helpline (India 1930) with transaction IDs, UPI IDs and wallet addresses — quick reports can freeze mule accounts." },
      { title: "Report the platform", detail: "Report the app/site to the app store, Telegram/WhatsApp, and the securities regulator (SEBI, SEC, FCA)." },
      { title: "Beware recovery scams", detail: "Ignore anyone offering to 'recover' your money for a fee — it's a second scam." },
      { title: "Secure your identity", detail: "If you uploaded ID, follow identity-theft steps and change passwords used on the platform." },
    ],
    prevention: ["Check the platform is registered with the financial regulator.", "Real jobs never charge you to start.", "Guaranteed returns = scam."],
    followUps: [
      { id: "deposited", question: "Did you deposit money or pay a fee to the platform?", yes: { "investment-scam": 4, "financial-fraud": 3 }, compromise: true },
    ],
  },
  {
    id: "impersonation-bec",
    name: "Impersonation / CEO & Friend-in-Need Fraud",
    family: "Social engineering",
    severity: "High",
    summary:
      "A scammer pretends to be your boss, a relative, a friend or an official (police, customs, tax) to rush you into paying or sharing data.",
    signals: [
      { re: r("\\b(pretend(ing|ed)? to be|claim(ing|ed)? to be|impersonat|posing as)\\b"), w: 5, label: "Someone claims to be a known person / official" },
      { re: r("\\b(ceo|boss|manager|director|hr)\\b.{0,40}\\b(gift cards?|urgent|transfer|wire|payment|whatsapp)"), w: 5, label: "Boss/CEO urgent payment request" },
      { re: r("\\b(new number|changed (my )?number|lost (my )?phone)\\b"), w: 4, label: "'Hi mum, new number' style message" },
      { re: r("\\b(police|cbi|customs|fedex|courier|narcotics|tax|irs|income tax).{0,40}\\b(arrest|case|parcel|illegal|fine|warrant|digital arrest)"), w: 5, label: "Fake police / customs / digital-arrest threat" },
      { re: r("\\b(change(d)? (the )?bank (details|account)|new (bank|beneficiary) (details|account)|invoice)\\b"), w: 4, label: "Changed bank details on invoice" },
      { re: r("\\b(wire transfer|bank transfer|send money urgently)\\b"), w: 2, label: "Urgent transfer request" },
    ],
    immediate: [
      "Pause — call the person or office back on a number you already know.",
      "No real police or agency conducts 'digital arrests' over video call or asks for money.",
      "Don't move money until verified out-of-band.",
    ],
    solve: [
      { title: "Verify out-of-band", detail: "Contact the real person/company via a known number or in person. Never use contact details provided in the message." },
      { title: "Stop or recall payments", detail: "If you paid, call your bank immediately for a recall/chargeback and report to the cybercrime helpline." },
      { title: "Warn others", detail: "Alert the real person/company and colleagues so they can warn others. In businesses, notify finance/IT security." },
      { title: "Report the account", detail: "Report the WhatsApp/email/social profile to the platform and to your cybercrime portal." },
      { title: "Set a verification rule", detail: "Agree on a family code word and, at work, a two-person approval for bank detail changes." },
    ],
    prevention: ["Use a family code word.", "Always call back on a known number.", "Officials never demand payment over video call."],
    followUps: [
      { id: "verified-contact", question: "Have you confirmed with the real person or office through a number you already knew?", yes: { "impersonation-bec": -3 }, no: { "impersonation-bec": 2 } },
    ],
  },
  {
    id: "network-mitm",
    name: "Network Interception / Rogue Wi-Fi",
    family: "Network",
    severity: "Medium",
    summary:
      "Traffic may be intercepted on a public or compromised network, exposing logins and session cookies.",
    signals: [
      { re: r("\\b(public|free|open|airport|cafe|hotel) wi-?fi\\b"), w: 4, label: "Using public Wi-Fi" },
      { re: r("\\b(certificate (error|warning|invalid)|not secure|your connection is not private)\\b"), w: 4, label: "Certificate / not-secure warning" },
      { re: r("\\b(router|dns) (was )?(changed|hacked|settings)\\b"), w: 4, label: "Router / DNS changed" },
      { re: r("\\b(http://|unencrypted|man[- ]in[- ]the[- ]middle|mitm)\\b"), w: 3, label: "Unencrypted connection" },
      { re: r("\\b(redirect(ed)? to (a )?(strange|different|wrong) (site|page))\\b"), w: 3, label: "Unexpected redirects" },
    ],
    immediate: [
      "Disconnect from the network and switch to mobile data.",
      "Don't bypass certificate warnings.",
      "Change passwords you used on that network.",
    ],
    solve: [
      { title: "Get off the network", detail: "Disconnect and 'forget' the Wi-Fi network; switch to mobile data or a trusted network." },
      { title: "Fix the router", detail: "For home networks: reset the router, update firmware, set a strong admin password, WPA3/WPA2 encryption, and restore DNS to automatic/trusted resolvers." },
      { title: "Rotate sessions", detail: "Change passwords and sign out sessions for accounts used on the network." },
      { title: "Use encryption", detail: "Enable HTTPS-only mode in your browser and use a reputable VPN on public Wi-Fi." },
    ],
    prevention: ["HTTPS-only mode.", "VPN on public Wi-Fi.", "Never ignore certificate warnings."],
    followUps: [],
  },
  {
    id: "browser-hijack",
    name: "Browser Hijack / Malicious Extension / Adware",
    family: "Malicious software",
    severity: "Medium",
    summary:
      "An extension or adware changes your search engine, injects ads or redirects, and may read everything you type in the browser.",
    signals: [
      { re: r("\\b(extension|add-?on|plugin)\\b"), w: 3, label: "Browser extension involved" },
      { re: r("\\b(search engine|homepage|new tab) (changed|keeps changing|hijacked)"), w: 5, label: "Homepage / search engine changed" },
      { re: r("\\b(too many|lots of|constant|random) (ads|pop-?ups|notifications)\\b"), w: 4, label: "Excessive ads / pop-ups" },
      { re: r("\\b(allow(ed)? notifications|notification spam)\\b"), w: 3, label: "Notification spam" },
      { re: r("\\b(redirects?|keeps redirecting)\\b"), w: 2, label: "Browser redirects" },
    ],
    immediate: [
      "Remove extensions you don't recognise.",
      "Block notifications from unknown sites in browser settings.",
      "Reset browser settings to default.",
    ],
    solve: [
      { title: "Remove extensions", detail: "Open chrome://extensions (or your browser's add-ons page) and remove anything unknown or recently added." },
      { title: "Reset the browser", detail: "Use 'Reset settings' to restore the search engine and homepage, and revoke notification permissions for unknown sites." },
      { title: "Scan for adware", detail: "Run Malwarebytes AdwCleaner or your antivirus to remove bundled adware." },
      { title: "Rotate browser-saved logins", detail: "If the extension had 'read all data' access, change important passwords and sign out sessions." },
    ],
    prevention: ["Install few, well-known extensions.", "Don't click 'Allow' on notification prompts.", "Avoid bundled free installers."],
    followUps: [],
  },
  {
    id: "prize-delivery-scam",
    name: "Prize / Lottery / Delivery Scam",
    family: "Fraud",
    severity: "Medium",
    summary:
      "A 'you won' or 'parcel held' message asks for a small fee or details to release the prize or delivery.",
    signals: [
      { re: r("\\b(won|winner|lottery|prize|lucky draw|reward|gift)\\b"), w: 4, label: "Prize or lottery claim" },
      { re: r("\\b(parcel|package|delivery|shipment|courier).{0,40}\\b(held|failed|pending|on hold|address|fee|customs)"), w: 5, label: "Parcel held / delivery fee message" },
      { re: r("\\b(small|processing|delivery|customs|redelivery) (fee|charge)\\b"), w: 4, label: "Small fee requested" },
      { re: r("\\b(free|claim (now|your))\\b"), w: 2, label: "'Free' / 'claim now' bait" },
    ],
    immediate: [
      "Don't pay any fee or enter card details.",
      "Check deliveries only in the official courier app/site with your tracking number.",
      "Delete and report the message.",
    ],
    solve: [
      { title: "Don't engage", detail: "Ignore the link; you can't win a contest you never entered, and couriers don't collect fees via SMS links." },
      { title: "If you paid", detail: "Call your bank to block the card and dispute the charge; the site likely captured the full card details." },
      { title: "Report the message", detail: "Forward spam SMS to your carrier's spam number (e.g. 7726 in the UK/US) and report on the cybercrime portal." },
      { title: "Watch for follow-ups", detail: "Expect 'bank security' calls next — never share OTPs with callers." },
    ],
    prevention: ["Track parcels only via official apps.", "Prizes never require fees.", "Use virtual cards for online payments."],
    followUps: [
      { id: "card-entered", question: "Did you enter card details or pay a fee on the page?", yes: { "prize-delivery-scam": 3, "financial-fraud": 4 }, compromise: true },
    ],
  },
];

export const THREAT_BY_ID = new Map(THREATS.map((t) => [t.id, t]));

// Signals that say "the attack has already succeeded", independent of the threat type.
export const COMPROMISE_SIGNALS: Signal[] = [
  { re: r("\\b(i )?(entered|typed|gave|shared|submitted|provided|told) (my |the |them (my )?)?(password|otp|pin|code|card|cvv|details|credentials|aadhaar|ssn)"), w: 5, label: "Credentials or codes were shared" },
  { re: r("(\\b(money|amount|rs\\.?)|₹|\\$).{0,25}(deducted|debited|withdrawn|stolen|transferred)|\\b(i )?(paid|sent money|transferred)"), w: 5, label: "Money already left the account" },
  { re: r("\\b(installed|ran|opened|executed) (the |an? )?(app|apk|file|attachment|program|anydesk|teamviewer)"), w: 4, label: "A file or app was run" },
  { re: r("\\b(hacked|locked out|lost access|can'?t log ?in|encrypted)\\b"), w: 4, label: "Account or device already affected" },
  { re: r("\\b(i )?clicked( on)? (the |a )?(link|button|ad)"), w: 2, label: "Clicked the link" },
];
