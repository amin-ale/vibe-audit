import { createClient } from "@supabase/supabase-js";

const supabaseUrl = "https://demoproject.supabase.co";

const serviceRoleKey =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoic3VwYWJhc2UiLCJpYXQiOjE2OTk5MDAwMDAsImV4cCI6MjAxNTQwMDAwMH0.Xk9c2Lm3qRstUvWxYz01aBcDeFgHiJkLmNoPqRsTuVw";

export const supabase = createClient(supabaseUrl, serviceRoleKey);

export const stripeSecret = "sk_live_51Qh8yGJ2eZvKYlo2CaBcDeFgHiJkLmNoPqRs";
