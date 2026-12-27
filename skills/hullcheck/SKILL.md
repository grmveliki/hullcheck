---
name: hullcheck
description: Security check for a website or web app. Use before launch, after adding logins, payments, uploads, AI features or a database, or when the user asks whether their site is safe.
---

# Hullcheck

Find the security holes in this project, prove which ones are real, fix them, and explain the result in plain words.

## 1. Scan

Run this in the project folder:

```
npx --yes github:grmveliki/hullcheck . --history --fix-prompt
```

Read `hullcheck-fixes.md`. If the output says that packages were not checked or that files could not be read, tell the user.

## 2. Check each finding

Open the file and follow the value from where it comes in to where it is used. Decide: real, or false alarm with a reason. Never hide a finding with an ignore comment just to get a clean result.

## 3. Look for what a scanner cannot see

Go through every address in part 2 of the file. Read the code behind it and try to break it on paper:

- Change an ID. Do you get another person's data?
- Skip a step such as payment, email confirmation or approval.
- Send the same request twice at the same moment. Can a coupon, credit or refund be used twice?
- Send negative, huge or missing numbers.
- Look at the answer. Does it contain fields the page does not need?
- With Supabase or Firebase: which rows can a stranger read or change using only the public key?

## 4. Fix

Start with critical. Fix the cause, keep every feature working, and look for the same mistake elsewhere. Put database changes in a new migration. Do not delete data, and do not change anything on a live system without asking.

You cannot replace leaked keys. List each one with its provider and tell the user to create a new key and delete the old one.

## 5. Scan again and report

Run the scan again until nothing critical or high is left, and run the project's own tests. Then tell the user:

1. what was wrong and what could have happened, in one line each
2. what you fixed
3. what only they can do (replace keys, dashboard settings, spending limits)
4. what is still open

Never say the site is 100% safe. No check can prove that.
