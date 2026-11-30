// sandbox.envs.create
@id("sandbox.envs.create")
permit(principal,
    action == AiOverload::Action::"sandbox.envs.create",
    resource is AiOverload::SandboxEnv);

// sandbox.envs.destroy
@id("sandbox.envs.destroy")
permit(principal,
    action == AiOverload::Action::"sandbox.envs.destroy",
    resource is AiOverload::SandboxEnv)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// sandbox.envs.exec
@id("sandbox.envs.exec")
permit(principal,
    action == AiOverload::Action::"sandbox.envs.exec",
    resource is AiOverload::SandboxEnv)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// sandbox.envs.files
@id("sandbox.envs.files")
permit(principal,
    action == AiOverload::Action::"sandbox.envs.files",
    resource is AiOverload::SandboxEnv)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// sandbox.envs.list
@id("sandbox.envs.list")
permit(principal,
    action == AiOverload::Action::"sandbox.envs.list",
    resource is AiOverload::SandboxEnv)
when { principal.roles.contains("org-admin") };

// sandbox.envs.read
@id("sandbox.envs.read")
permit(principal,
    action == AiOverload::Action::"sandbox.envs.read",
    resource is AiOverload::SandboxEnv)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// sandbox.toolsets.list
@id("sandbox.toolsets.list")
permit(principal,
    action == AiOverload::Action::"sandbox.toolsets.list",
    resource is AiOverload::SandboxToolset);
