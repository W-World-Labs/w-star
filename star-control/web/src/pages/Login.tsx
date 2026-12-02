import { useEffect } from "react";
import { Link } from "react-router-dom";
import { Button, Card } from "@heroui/react";
import { api } from "../api";

const PAGE_TITLE = "Log in to Star — Tunnel Control Plane";
const PAGE_DESC =
  "Sign in with W-ID to manage free-subdomain tunnels, multi-region agents, and TCP/HTTP exposure from the Star control plane.";

export default function Login() {
  useEffect(() => {
    document.title = PAGE_TITLE;
    const meta = document.querySelector('meta[name="description"]');
    if (meta) meta.setAttribute("content", PAGE_DESC);
  }, []);

  return (
    <div className="min-h-screen flex flex-col items-center justify-center px-4 py-12">
      <Card className="bg-card border border-white/5 w-full max-w-md">
        <Card.Content className="p-8 text-center">
          <div className="text-4xl mb-2" aria-hidden>
            ⭐
          </div>
          <h1 className="text-2xl font-semibold mb-1">Star</h1>
          <p className="text-gray-400 text-sm mb-6">
            Self-hosted tunnels · free subdomains · multi-region agents
          </p>
          <Button
            variant="primary"
            className="w-full bg-accent text-black font-medium"
            onPress={() => {
              window.location.href = api.loginUrl;
            }}
          >
            Log in with W
          </Button>
          <p className="text-gray-500 text-xs mt-4">
            Authenticated via W-ID. Tunnel tokens bind to your account; agents
            verify with the control plane.
          </p>
          <p className="text-gray-400 text-sm mt-5">
            <Link to="/quick" className="text-accent hover:underline">
              Or start a temporary tunnel without an account
            </Link>
          </p>
        </Card.Content>
      </Card>

      {/* On-page / GEO body (visible to users + crawlers after hydration) */}
      <section className="mt-10 max-w-2xl text-left text-sm text-gray-400 space-y-4">
        <h2 className="text-base font-medium text-gray-200">
          What is Star?
        </h2>
        <p>
          <strong className="text-gray-300">Star</strong> is a self-hosted
          tunnel platform (an ngrok-style alternative). After W-ID login, you
          can publish local TCP, UDP, or HTTP services through regional agents
          on free subdomains — multiplexed over a single WebSocket connection.
        </p>
        <h2 className="text-base font-medium text-gray-200">Why use it</h2>
        <ul className="list-disc pl-5 space-y-1">
          <li>Free subdomain assignment under regional agent domains</li>
          <li>Control plane + agent architecture (not a single SaaS edge)</li>
          <li>W-ID SSO for audit-friendly identity</li>
          <li>CLI (`star login` / `star http`) and Rust SDK</li>
        </ul>
        <h2 className="text-base font-medium text-gray-200">FAQ</h2>
        <div>
          <h3 className="text-gray-300 font-medium">Is Star public SaaS?</h3>
          <p>
            This console is the hosted control plane at star.myfastools.com.
            The stack is designed to be self-hosted; agents register with the
            control plane and terminate tunnel traffic.
          </p>
        </div>
        <div>
          <h3 className="text-gray-300 font-medium">
            Which protocols are supported?
          </h3>
          <p>
            TCP and UDP on assigned ports, and HTTP routed by subdomain, all
            over multiplexed WebSocket streams (up to 256 concurrent).
          </p>
        </div>
      </section>
    </div>
  );
}
