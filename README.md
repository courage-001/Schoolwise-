# Schoolwise

A web platform for Zimbabwean schools to manage school fees and talk to parents on WhatsApp.

## Files
- `index.html`: landing page
- `app.html`: the app (login, school registration, students, payments)
- `schoolwise_update_15.sql`: database changes for Supabase

## Setup
1. Create a project at supabase.com and run the SQL in the SQL Editor.
2. Open `app.html` and replace `YOUR_SUPABASE_PROJECT_URL` and `YOUR_SUPABASE_PUBLISHABLE_KEY` with the values from Supabase > Project Settings > API.
3. Upload the folder to any static web host.

Never put the Supabase **secret** or **service_role** key in these files.
