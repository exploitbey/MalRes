class FluidCursor {
    constructor() {
        this.canvas = document.createElement('canvas');
        this.ctx = this.canvas.getContext('2d', { alpha: true });
        this.canvas.style.position = 'fixed';
        this.canvas.style.top = '0';
        this.canvas.style.left = '0';
        this.canvas.style.width = '100vw';
        this.canvas.style.height = '100vh';
        this.canvas.style.pointerEvents = 'none';
        this.canvas.style.zIndex = '9999';
        document.body.appendChild(this.canvas);

        this.points = [];
        this.maxPoints = 40; // Length of the trail
        this.mouse = { x: window.innerWidth / 2, y: window.innerHeight / 2 };
        this.hue = 0;

        window.addEventListener('resize', () => this.resize());
        window.addEventListener('mousemove', (e) => {
            this.mouse.x = e.clientX;
            this.mouse.y = e.clientY;
        });

        this.resize();
        this.animate();
    }

    resize() {
        this.canvas.width = window.innerWidth;
        this.canvas.height = window.innerHeight;
    }

    animate() {
        this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);

        // Add current mouse position to points
        this.points.push({ x: this.mouse.x, y: this.mouse.y });
        if (this.points.length > this.maxPoints) {
            this.points.shift();
        }

        // Draw trail
        if (this.points.length > 1) {
            this.ctx.beginPath();
            this.ctx.moveTo(this.points[0].x, this.points[0].y);

            for (let i = 1; i < this.points.length - 1; i++) {
                const xc = (this.points[i].x + this.points[i + 1].x) / 2;
                const yc = (this.points[i].y + this.points[i + 1].y) / 2;
                this.ctx.quadraticCurveTo(this.points[i].x, this.points[i].y, xc, yc);
            }

            this.ctx.lineTo(this.points[this.points.length - 1].x, this.points[this.points.length - 1].y);
            
            // Rainbow glow effect
            this.hue = (this.hue + 2) % 360;
            this.ctx.strokeStyle = `hsl(${this.hue}, 100%, 60%)`;
            this.ctx.lineWidth = 4;
            this.ctx.lineCap = 'round';
            this.ctx.lineJoin = 'round';
            
            this.ctx.shadowBlur = 15;
            this.ctx.shadowColor = `hsl(${this.hue}, 100%, 60%)`;
            
            // Fading out the tail
            for (let i = 0; i < this.points.length; i++) {
                const alpha = i / this.points.length;
                this.ctx.globalAlpha = alpha;
            }

            this.ctx.stroke();
            this.ctx.globalAlpha = 1; // reset
        }

        requestAnimationFrame(() => this.animate());
    }
}

document.addEventListener('DOMContentLoaded', () => {
    new FluidCursor();
});
