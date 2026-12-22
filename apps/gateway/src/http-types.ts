export interface GatewayEnv {
  Variables: {
    authRole: "agent" | "admin";
    agentId: string;
  };
}
