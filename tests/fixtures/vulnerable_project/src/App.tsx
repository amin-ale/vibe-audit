import { supabase } from "./lib/supabaseClient";

export default function App() {
  async function loadProfiles() {
    const { data } = await supabase.from("profiles").select("*");
    return data;
  }

  return <main onLoad={loadProfiles}>vibe demo</main>;
}
