(() => {
    type Model = { id: string; label: string; kind: 'hf-gguf' | 'openai-compatible'; ggufPath?: string; baseUrl?: string; model?: string; maxContextTokens?: number; hasToken?: boolean };
    type Agent = { id: number; name: string; role: string; enabled: boolean; models: Record<'think' | 'act' | 'verify', Model>; maxLoops?: number; maxRetries?: number; systemPrompt?: string; safetyPolicy?: string };
    type EditorState = { agent: Agent; profiles: Model[]; defaultMaxLoops: number };
    const editorApi = window.redDokebi;
    let state: EditorState | null = null;

    function node<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, text?: string) {
        const element = document.createElement(tag);
        if (className) element.className = className;
        if (text !== undefined) element.textContent = text;
        return element;
    }

    function field(root: HTMLElement, label: string, control: HTMLElement) {
        const wrapper = node('div', 'field');
        wrapper.appendChild(node('label', undefined, label));
        wrapper.appendChild(control);
        root.appendChild(wrapper);
    }

    function render() {
        const root = document.querySelector('#agentWindow');
        if (!root || !state) return;
        root.replaceChildren();
        const header = node('header', 'agent-window-head');
        header.appendChild(node('div', 'agent-window-title', state.agent.name));
        const enabled = node('label', 'check');
        const enabledInput = node('input');
        enabledInput.type = 'checkbox';
        enabledInput.checked = state.agent.enabled;
        enabledInput.addEventListener('change', () => { if (state) state.agent.enabled = enabledInput.checked; });
        enabled.appendChild(enabledInput);
        enabled.appendChild(node('span', undefined, '실행에 포함'));
        header.appendChild(enabled);
        root.appendChild(header);

        const body = node('div', 'agent-window-body');
        const basics = node('section', 'card');
        basics.appendChild(node('h3', undefined, 'Agent 기본 설정'));
        const name = node('input');
        name.type = 'text';
        name.value = state.agent.name;
        name.addEventListener('input', () => { if (state) state.agent.name = name.value; });
        field(basics, '이름', name);
        const role = node('input');
        role.type = 'text';
        role.value = state.agent.role;
        role.addEventListener('input', () => { if (state) state.agent.role = role.value; });
        field(basics, '역할', role);
        const loops = node('input');
        loops.type = 'number';
        loops.min = '1';
        loops.max = '8';
        loops.value = String(state.agent.maxLoops || state.defaultMaxLoops);
        loops.addEventListener('input', () => {
            if (state) state.agent.maxLoops = Math.max(1, Math.min(8, Number(loops.value || 1)));
        });
        field(basics, 'Loop 횟수', loops);
        const retries = node('input');
        retries.type = 'number';
        retries.min = '0';
        retries.max = '3';
        retries.value = String(state.agent.maxRetries || 0);
        retries.addEventListener('input', () => {
            if (state) state.agent.maxRetries = Math.max(0, Math.min(3, Number(retries.value || 0)));
        });
        field(basics, '최대 재시도', retries);
        body.appendChild(basics);

        const models = node('section', 'card');
        models.appendChild(node('h3', undefined, 'Think · Act · Verify 모델'));
        for (const runtimeRole of ['think', 'act', 'verify'] as const) {
            const select = node('select');
            if (!state.profiles.length) {
                select.appendChild(node('option', undefined, '모델 프로필을 먼저 추가하세요'));
            }
            for (const profile of state.profiles) {
                const option = node('option', undefined, profile.label);
                option.value = profile.id;
                option.selected = state.agent.models[runtimeRole]?.id === profile.id;
                select.appendChild(option);
            }
            select.addEventListener('change', () => {
                const chosen = state?.profiles.find((profile) => profile.id === select.value);
                if (state && chosen) state.agent.models[runtimeRole] = { ...chosen };
            });
            field(models, `${runtimeRole.toUpperCase()} 모델`, select);
        }
        body.appendChild(models);

        const prompts = node('section', 'card');
        prompts.appendChild(node('h3', undefined, '시스템 프롬프트 / 안전 정책'));
        prompts.appendChild(node('div', 'kv', '시스템 프롬프트와 안전 정책은 별도로 모델에 전달됩니다. Rust core의 하드 제한은 완화되지 않습니다.'));
        const system = node('textarea', 'agent-prompt-editor');
        system.rows = 8;
        system.value = state.agent.systemPrompt || '';
        system.placeholder = 'Agent의 역할, 판단 기준, 출력 형식';
        system.addEventListener('input', () => { if (state) state.agent.systemPrompt = system.value; });
        field(prompts, '시스템 프롬프트', system);
        const safety = node('textarea', 'agent-safety-editor');
        safety.rows = 7;
        safety.value = state.agent.safetyPolicy || '';
        safety.placeholder = '허용 범위, 금지 행동, 증거와 비밀정보 처리';
        safety.addEventListener('input', () => { if (state) state.agent.safetyPolicy = safety.value; });
        field(prompts, '안전 정책', safety);
        body.appendChild(prompts);
        root.appendChild(body);

        const footer = node('footer', 'agent-window-foot');
        const save = node('button', 'btn btn-primary', '저장하고 적용');
        save.type = 'button';
        save.addEventListener('click', async () => {
            save.disabled = true;
            const result = await editorApi.saveAgentEditor(state!);
            save.textContent = result.ok ? '적용됨' : '저장 실패';
            window.setTimeout(() => {
                save.textContent = '저장하고 적용';
                save.disabled = false;
            }, 1200);
        });
        footer.appendChild(save);
        root.appendChild(footer);
    }

    editorApi.onAgentEditorInit((next) => {
        state = {
            agent: { ...next.agent, models: { think: { ...next.agent.models.think }, act: { ...next.agent.models.act }, verify: { ...next.agent.models.verify } } },
            profiles: next.profiles.map((profile) => ({ ...profile })),
            defaultMaxLoops: next.defaultMaxLoops,
        };
        document.title = `Red Dokebi — ${state.agent.name}`;
        render();
    });
})();
